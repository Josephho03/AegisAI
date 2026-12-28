#!/usr/bin/env python3
"""Proves that the AegisAI sensor works on this computer: Windows, Mac or Linux.

It makes a new temporary folder with three small files, connects this computer to AegisAI under a test
name, and then changes, deletes and restores only those files. Nothing else on the computer is touched.
Standard library only, so it runs with the same Python as the sensor.

    python scripts/check_sensor.py
"""

from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import platform
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = {"settings.conf": b"require_mfa: true\nsession_minutes: 30\n", "notes with spaces.txt": "Prices: 10 €\r\nCafé\r\n".encode(), "sub/page.html": b"<h1>Hello</h1>\n"}


class WrongPassword(Exception):
    pass


class Api:
    """The same requests the website makes, with the same sign-in and the same permissions."""

    def __init__(self, server: str, email: str, password: str):
        self.base = server.rstrip("/") + "/api/v1"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""
        self.call("/auth/login", {"email": email, "password": password})
        self.csrf = self.call("/me")["csrf_token"]

    def call(self, path: str, body: dict | None = None) -> dict:
        request = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),  # noqa: S310 - the address is the person's own
                                         headers={"Content-Type": "application/json", "X-CSRF-Token": self.csrf})
        try:
            with self.opener.open(request, timeout=30) as answer:
                return json.loads(answer.read())
        except urllib.error.HTTPError as err:
            try:
                message = json.loads(err.read())["error"]["message"]
            except (ValueError, KeyError, TypeError):
                message = f"The server answered {err.code}."
            if path == "/auth/login" and err.code == 401:
                raise WrongPassword(message) from err
            raise SystemExit(f"AegisAI refused a request ({path}): {message}") from err
        except OSError as err:
            raise SystemExit(f"AegisAI cannot be reached at {self.base}. Is Docker Desktop running and AegisAI started? ({err})") from err


def wait(what: str, look: Callable[[], object], seconds: float = 180) -> object:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = look()
        if found:
            return found
        time.sleep(0.5)
    raise TimeoutError(f"Waited {seconds:.0f} seconds for: {what}")


def from_env(name: str) -> str:
    env = ROOT / ".env"
    lines = env.read_text().splitlines() if env.exists() else []
    return next((x.partition("=")[2].strip() for x in lines if x.startswith(name + "=")), "")


def sign_in(server: str, email: str, password: str) -> Api:
    """The password from .env only works until someone changes it in the app. Then this asks, and it is never saved or shown."""
    for attempt in range(4):
        if password:
            try:
                return Api(server, email, password)
            except WrongPassword:
                if not sys.stdin or not sys.stdin.isatty():
                    raise SystemExit(f"The password for {email} is not right. Pass the current one with --password.") from None
                print("The password in .env is not the current one." if attempt == 0 else "That was not right.", "It was probably changed under Settings." if attempt == 0 else "")
        if attempt < 3:
            password = getpass.getpass(f"Password for {email} (you will not see it while you type): ")
    raise SystemExit("Three wrong passwords. Wait a minute, then try again.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Checks the AegisAI sensor on this computer with a temporary test folder.")
    ap.add_argument("--server", default=f"http://localhost:{from_env('WEB_PORT') or '8080'}")
    ap.add_argument("--email", default="responder@aegis.local")
    ap.add_argument("--password", default="", help="left out: AEGIS_DEMO_PASSWORD from .env is used")
    ap.add_argument("--expect-signins", type=int, metavar="N", default=-1, help="fail unless at least N sign-in records are read")
    args = ap.parse_args()
    api, results = sign_in(args.server, args.email, args.password or from_env("AEGIS_DEMO_PASSWORD")), []
    before = api.call("/me")["workspace"]["id"]
    api.call("/me/workspace", {"workspace_id": "ws-live"})

    def step(name: str, ok: bool, detail: str = "", warn: bool = False) -> None:
        results.append(ok or warn)
        print(f"  [{'PASS' if ok else 'NOTE' if warn else 'FAIL'}] {name}{': ' + detail if detail else ''}", flush=True)

    print(f"Checking the sensor on {platform.system()} {platform.release()}, Python {platform.python_version()}")
    with tempfile.TemporaryDirectory(prefix="aegis-check-", ignore_cleanup_errors=True) as temp:
        folder, log = Path(temp).resolve() / "watched", Path(temp) / "sensor.log"
        for name, content in FILES.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_bytes(content)
        made = api.call("/computers", {"name": f"Self-check {time.strftime('%H:%M:%S')}"})
        here = f"/computers/{made['id']}"
        with log.open("w") as out:
            sensor = subprocess.Popen([sys.executable, str(ROOT / "sensor" / "aegis_sensor.py"), "--server", args.server, "--enroll", made["code"], "--watch", str(folder),  # noqa: S603
                                       "--allow-restore", "--state", str(Path(temp) / "state"), "--interval", "1"], stdout=out, stderr=subprocess.STDOUT)
        try:
            def mine() -> dict:
                return next(c for c in api.call("/systems")["computers"] if c["id"] == made["id"])

            def files() -> dict[str, dict]:
                return {Path(f["path"]).name: f for f in api.call(here + "/files")["items"]}

            def incident() -> dict | None:
                for row in api.call("/incidents")["items"]:
                    if row["incident_type"] == "host_file_change" and row["status"] == "AWAITING_APPROVAL":
                        full = api.call(f"/incidents/{row['id']}")
                        if made["asset_id"] in [a["id"] for a in full["assets"]]:
                            return full
                return None

            wait("the first report from the sensor", lambda: len(files()) == len(FILES))
            step("Connected, and every test file was reported", True)
            api.call(here + "/approve", {"reason": "Files made by the self-check"})
            wait("the sensor to save its own copies", lambda: len(list((Path(temp) / "state" / "copies").glob("*"))) >= len(FILES))
            time.sleep(3)

            def damage_and_repair(label: str, hurt: Callable[[], None], victim: str) -> None:
                hurt()
                found = wait(f"an incident after: {label}", incident)
                action = next(a for a in found["plans"][0]["actions"] if a["status"] == "PROPOSED")  # type: ignore[index]
                api.call(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": "Self-check of the sensor"})
                api.call(f"/actions/{action['id']}/execute", {})
                end = wait("the repair to be checked", lambda: (lambda i: i if i["status"] in ("RESOLVED", "ROLLBACK_PENDING", "FAILED") else None)(api.call(f"/incidents/{found['id']}")))  # type: ignore[index]
                same = (folder / victim).exists() and (folder / victim).read_bytes() == FILES[victim]
                step(f"{label}: caught, approved, put back and verified", end["status"] == "RESOLVED" and same, "" if same else f"status {end['status']}")  # type: ignore[index]

            damage_and_repair("File changed", lambda: void((folder / "settings.conf").write_bytes(b"require_mfa: false\n")), "settings.conf")
            damage_and_repair("File deleted", lambda: (folder / "notes with spaces.txt").unlink(), "notes with spaces.txt")

            state = mine()
            sources = state.get("sources") or {}
            problem = sources.get("error", "")
            count = api.call("/hunt?hours=48&q=" + urllib.parse.quote(f'type:auth asset:"{made["asset_id"]}"'))["total"] if not problem else 0
            step("Sign-in records can be read", not problem and count >= args.expect_signins, problem or f"{sources.get('signins')}, {count} in the last day", warn=args.expect_signins < 0)
            seen = wait("the list of accounts, ports and startup items", lambda: (lambda v: v if v["reported_at"] else None)(api.call(here + "/inventory")))
            for part, name in (("account", "Accounts"), ("port", "Open ports"), ("startup", "Startup items")):
                missing = part in seen["unread"]  # type: ignore[index]
                step(f"{name} can be read", not missing, "" if missing else f"{len(seen['items'][part])} found")  # type: ignore[index]
        except TimeoutError as err:
            step(str(err), False)
        finally:
            sensor.terminate()
            sensor.wait(timeout=20)
            for row in api.call("/incidents?size=50")["items"]:  # leave nothing behind for anyone to wonder about
                if made["asset_id"] in [a["id"] for a in row["assets"]] and row["status"] in ("INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL"):
                    api.call(f"/incidents/{row['id']}/dismiss", {"reason": "Made by the self-check of the sensor", "verdict": "expected"})
            api.call(here + "/disconnect", {})
            api.call("/me/workspace", {"workspace_id": before})
            if not all(results):
                print("\nWhat the sensor said:\n" + log.read_text(errors="replace")[-3000:])
    good = bool(results) and all(results)
    print("\nEverything works on this computer." if good else "\nSomething failed. Copy all of this text and send it to whoever helps you with AegisAI.")
    return 0 if good else 1


def void(_: object) -> None:
    """Lets a function that returns something be used where nothing is expected."""


if __name__ == "__main__":
    sys.exit(main())
