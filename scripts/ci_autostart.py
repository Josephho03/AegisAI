#!/usr/bin/env python3
"""For the automated checks only, on GitHub's own throwaway machines: does `--install` really keep the sensor running?

It installs the sensor the way a person would, waits until AegisAI hears from the background program, changes a
file to see whether it is still watching, and takes everything away again. On Windows it also runs the sensor as
a new user without administrator rights: the missing sign-in records must be explained, and must be there once that
user may read them, which is all that `--install` asks Windows for.
"""

from __future__ import annotations

import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from check_sensor import ROOT, Api, wait

SENSOR = ROOT / "sensor" / "aegis_sensor.py"


def run(*args: str) -> str:
    done = subprocess.run([sys.executable, str(SENSOR), *args], capture_output=True, text=True, timeout=120)  # noqa: S603
    print("   ", (done.stdout + done.stderr).strip().replace("\n", "\n    "), flush=True)
    if done.returncode:
        raise SystemExit(f"The sensor ended with code {done.returncode}.")
    return done.stdout


def main() -> int:
    if os.environ.get("CI") != "true":
        raise SystemExit("This script only runs on GitHub's test machines. On your own computer, use scripts/check_sensor.py.")
    server, api = sys.argv[1], Api(sys.argv[1], "responder@aegis.local", sys.argv[2])
    api.call("/me/workspace", {"workspace_id": "ws-live"})

    def view(made: dict) -> dict:
        return next(c for c in api.call("/systems")["computers"] if c["id"] == made["id"])

    def until(what: str, look: Callable[[], object]) -> None:
        wait(what, look, 150)
        print(f"  [PASS] {what}", flush=True)

    temp = Path(tempfile.mkdtemp(prefix="aegis-auto-")).resolve()
    folder, state = temp / "watched", temp / "state"
    folder.mkdir()
    (folder / "door.txt").write_text("locked\n")
    made = api.call("/computers", {"name": "Autostart check"})
    run("--server", server, "--enroll", made["code"], "--watch", str(folder), "--allow-restore", "--state", str(state), "--install")
    until("the background sensor reports, and says it starts by itself", lambda: (lambda c: c["state"] == "online" and c["autostart"] and c["allow_restore"] and c["counts"]["files"] == 1)(view(made)))
    api.call(f"/computers/{made['id']}/approve", {"reason": "Made by the check"})
    time.sleep(8)
    (folder / "door.txt").write_text("open\n")
    until("the background sensor notices a changed file", lambda: view(made)["counts"]["changed"] == 1)
    if "no longer starts" not in run("--state", str(state), "--uninstall"):
        raise SystemExit("It did not find what it had installed.")
    if "was not set to start" not in run("--state", str(state), "--uninstall"):
        raise SystemExit("It was still installed.")
    until("the background sensor is gone", lambda: (lambda c: c["state"] == "offline" or c["stopped_at"])(view(made)))
    api.call(f"/computers/{made['id']}/disconnect", {})
    if platform.system() == "Windows":
        plain_user(api, server, view)
    print("Starting with the computer works here.")
    return 0


def plain_user(api: Api, server: str, view: Callable[[dict], dict]) -> None:
    place, word = Path("C:/aegis-plain"), secrets.token_urlsafe(16) + "aA1!"
    (place / "watched").mkdir(parents=True)
    (place / "watched" / "door.txt").write_text("locked\n")
    made = api.call("/computers", {"name": "Ordinary user"})
    script = (f"$p=ConvertTo-SecureString '{word}' -AsPlainText -Force;New-LocalUser aegis-plain -Password $p|Out-Null;"
              "Add-LocalGroupMember -SID 'S-1-5-32-545' -Member aegis-plain -ErrorAction SilentlyContinue;"
              f"icacls C:\\aegis-plain /grant 'aegis-plain:(OI)(CI)F'|Out-Null;Copy-Item '{SENSOR}' C:\\aegis-plain\\sensor.py;"
              "$c=New-Object System.Management.Automation.PSCredential('.\\aegis-plain',$p);"
              f"$x=Start-Process '{sys.executable}' -Credential $c -WorkingDirectory C:\\aegis-plain -PassThru -Wait -RedirectStandardOutput C:\\aegis-plain\\out.txt -RedirectStandardError C:\\aegis-plain\\err.txt "
              f"-ArgumentList 'C:\\aegis-plain\\sensor.py','--server','{server}','--enroll','{made['code']}','--watch','C:\\aegis-plain\\watched','--state','C:\\aegis-plain\\state','--once';"
              "Get-Content C:\\aegis-plain\\out.txt,C:\\aegis-plain\\err.txt;exit $x.ExitCode")
    done = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=240)  # noqa: S603, S607
    print("   ", (done.stdout + done.stderr).strip()[-1500:].replace("\n", "\n    "))
    told = (view(made)["sources"] or {}).get("error", "")
    print("    AegisAI shows:", told or "nothing")
    if "administrator" not in told.lower():
        raise SystemExit("An ordinary Windows user was not told why sign-ins are missing.")
    print("  [PASS] an ordinary user is told why Windows hides the sign-ins")
    again = (f"Add-LocalGroupMember -SID 'S-1-5-32-573' -Member aegis-plain;$p=ConvertTo-SecureString '{word}' -AsPlainText -Force;"
             "$c=New-Object System.Management.Automation.PSCredential('.\\aegis-plain',$p);"
             f"$x=Start-Process '{sys.executable}' -Credential $c -WorkingDirectory C:\\aegis-plain -PassThru -Wait -RedirectStandardOutput C:\\aegis-plain\\out.txt -RedirectStandardError C:\\aegis-plain\\err.txt "
             "-ArgumentList 'C:\\aegis-plain\\sensor.py','--state','C:\\aegis-plain\\state','--once';"
             "Get-Content C:\\aegis-plain\\out.txt,C:\\aegis-plain\\err.txt;exit $x.ExitCode")
    done = subprocess.run(["powershell", "-NoProfile", "-Command", again], capture_output=True, text=True, timeout=240)  # noqa: S603, S607
    print("   ", (done.stdout + done.stderr).strip()[-1500:].replace("\n", "\n    "))
    sources = view(made)["sources"] or {}
    if sources.get("error") or not sources.get("signins"):
        raise SystemExit(f"Still hidden after joining Event Log Readers: {sources}")
    print("  [PASS] the same ordinary user reads the sign-ins after joining Event Log Readers, without administrator rights")
    api.call(f"/computers/{made['id']}/disconnect", {})


if __name__ == "__main__":
    sys.exit(main())
