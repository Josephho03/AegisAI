#!/usr/bin/env python3
"""AegisAI sensor: reports real sign-ins and file changes from this computer.

One file, standard library only, so you can read all of it before you run it.

What it reads   sign-in records from the operating system, the folders you name with --watch, and the
                names of local accounts, open ports and programs that start by themselves.
What it sends   account names, source addresses, port numbers, file paths, sizes and SHA-256 hashes.
                File contents never leave this computer. --no-inventory leaves out accounts, ports and startup.
What it changes nothing, unless you start it with --allow-restore. Then it can put back one approved
                version of one watched file, and only after a person approves that exact action.

There is no command in here that runs a program, deletes a file or opens a port on request.

    python sensor/aegis_sensor.py --enroll CODE --watch "C:\\Users\\me\\Documents\\important"
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "1.1.1"
MAX_FILES = 2000
MAX_COPY = 5 * 1024 * 1024  # larger files are watched, but no copy is kept, so they cannot be restored
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"}
UTC = timezone.utc  # noqa: UP017 - keeps the sensor working on Python 3.9


# ---- sign-in records -------------------------------------------------------------------------------

_SSH = re.compile(
    r"(?P<what>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) "
    r"from (?P<ip>[0-9A-Fa-f.:]+)(?:%\S+)? port \d+")
_PAM_FAIL = re.compile(r"pam_unix\((?P<svc>[\w.-]+):auth\): authentication failure;.*?(?:rhost=(?P<ip>\S*))?\s+user=(?P<user>\S+)")
_PAM_OLD = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")
_PAM_OPEN = re.compile(r"pam_unix\((?P<svc>login|gdm-password|lightdm|sddm):session\): session opened for user (?P<user>[^\s(]+)")
_REPEAT = re.compile(r"message repeated (?P<n>\d+) times: \[ (?P<text>.*)\]\s*$")
_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ (?P<proc>[\w./()-]+?)(?:\[\d+\])?: (?P<msg>.*)$")
_MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def parse_message(proc: str, message: str) -> list[dict]:
    """One log message to zero or more sign-ins. sshd reports one failure twice; only one is counted."""
    repeat = _REPEAT.search(message)
    if repeat:
        return parse_message(proc, repeat["text"].strip()) * min(int(repeat["n"]), 100)
    if proc == "sshd(pam_unix)":  # the format of older Linux systems
        hit = _PAM_OLD.search(message)
        return [{"user": hit["user"] or "(not recorded)", "source_ip": hit["ip"], "service": "ssh", "method": "password",
                 "known_user": bool(hit["user"]), "outcome": "failure"}] if hit else []
    if "sshd" in proc:
        hit = _SSH.search(message)
        if not hit:
            return []
        return [{"user": hit["user"].strip() or "(empty)", "source_ip": hit["ip"], "service": "ssh",
                 "method": hit["method"], "known_user": not hit["invalid"],
                 "outcome": "success" if hit["what"] == "Accepted" else "failure"}]
    hit = _PAM_FAIL.search(message)
    if hit and hit["svc"] != "sshd":
        return [{"user": hit["user"], "source_ip": hit["ip"] or "local", "service": hit["svc"], "method": "password",
                 "known_user": True, "outcome": "failure"}]
    hit = _PAM_OPEN.search(message)
    if hit:
        return [{"user": hit["user"], "source_ip": "local", "service": hit["svc"], "method": "password",
                 "known_user": True, "outcome": "success"}]
    return []


def parse_time(text: str, now: datetime) -> datetime:
    if text[0].isdigit():
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    month, day, clock = text.split()
    hour, minute, second = map(int, clock.split(":"))
    local = now.astimezone()
    found = local.replace(month=_MONTHS[month], day=int(day), hour=hour, minute=minute, second=second, microsecond=0)
    # Classic syslog has no year: a date in the future belongs to last year.
    return found.replace(year=found.year - 1) if found > local + timedelta(days=1) else found


def parse_syslog(lines, now: datetime) -> list[dict]:
    out = []
    for line in lines:
        hit = _LINE.match(line)
        if not hit:
            continue
        for n, item in enumerate(parse_message(hit["proc"], hit["msg"])):
            try:
                at = parse_time(hit["ts"], now)
            except (ValueError, KeyError):
                continue
            out.append({**item, "at": at.isoformat(), "id": digest(f"{line}|{n}")[:40]})
    return out


# Logon types a person causes: console, network, unlock, remote desktop, cached. Services are left out.
_WIN_TYPES = {2: "console", 3: "network", 7: "unlock", 10: "remote desktop", 11: "console"}
_WIN_SYSTEM = re.compile(r"^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+|-|.*\$)$", re.I)
_WIN_SCRIPT = (
    "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "try{$e=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=[datetime]::Parse('%s').ToLocalTime()} -MaxEvents 2000}"
    "catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){'[]';exit 0};throw};"
    "$o=@($e|ForEach-Object{$x=[xml]$_.ToXml();$d=@{};$x.Event.EventData.Data|ForEach-Object{$d[$_.Name]=$_.'#text'};"
    "@{r=$_.RecordId;id=$_.Id;t=$_.TimeCreated.ToUniversalTime().ToString('o');u=$d.TargetUserName;ip=$d.IpAddress;lt=$d.LogonType}});"
    "ConvertTo-Json -Compress -InputObject $o")


def parse_windows(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        kind, user = int(r.get("lt") or 0), r.get("u") or ""
        if kind not in _WIN_TYPES or _WIN_SYSTEM.match(user):
            continue
        ip = r.get("ip") or ""
        out.append({"id": f"win-{r['r']}", "at": re.sub(r"(\.\d{6})\d*", r"\1", r["t"]).replace("Z", "+00:00"), "user": user,
                    "source_ip": "local" if ip in ("", "-", "::1", "127.0.0.1") else ip.replace("::ffff:", ""),
                    "service": _WIN_TYPES[kind], "method": "password", "known_user": True,
                    "outcome": "success" if int(r["id"]) == 4624 else "failure"})
    return out


def _run(command: list[str]) -> str:
    done = subprocess.run(command, capture_output=True, timeout=90, check=False)  # noqa: S603 - fixed commands only
    if done.returncode != 0:
        text = done.stderr.decode(errors="replace").strip().splitlines()
        raise OSError(text[0][:200] if text else f"{command[0]} failed")
    return done.stdout.decode(errors="replace")


MAC_GAP = "This version of macOS does not write SSH sign-ins to its log, so they cannot be watched here. Everything else still is."


class SignIns:
    """Reads new sign-in records since the last call. Every reader here only reads."""

    def __init__(self, log_file: str | None, since: datetime):
        self.log_file, self.since, self.offset, self.seen = log_file, since, 0, set()
        self.name, self.error, self.gap = "", "", ""

    def read(self) -> list[dict]:
        started = datetime.now(UTC)
        try:
            items = self._collect()
            self.error = self.gap
        except (OSError, subprocess.SubprocessError, ValueError) as err:
            self.error = str(err)[:200]
            return []
        # Overlap the next read a little so a record written late is not missed; ids remove repeats.
        fresh = [i for i in items if i["id"] not in self.seen and datetime.fromisoformat(i["at"]) >= self.since - timedelta(minutes=2)]
        self.since = started - timedelta(seconds=30)
        self.seen = set(list(self.seen)[-5000:]) | {i["id"] for i in items}
        return fresh

    def _collect(self) -> list[dict]:
        now = datetime.now(UTC)
        if self.log_file:
            self.name = self.log_file
            return self._tail(Path(self.log_file), now)
        system = platform.system()
        if system == "Windows":
            self.name = "Windows Security log"
            text = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _WIN_SCRIPT % self.since.strftime("%Y-%m-%dT%H:%M:%SZ")])
            return parse_windows(json.loads(text or "[]"))
        if system == "Darwin":
            self.name = "macOS unified log (SSH)"
            text = _run(["log", "show", "--style", "ndjson", "--start", self.since.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                         "--predicate", 'process BEGINSWITH "sshd"'])
            out, senders = [], set()
            for line in text.splitlines():
                with contextlib.suppress(ValueError, KeyError):
                    row = json.loads(line)
                    senders.add(os.path.basename(row.get("senderImagePath", "")).startswith("sshd"))
                    at = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z").isoformat()
                    out += [{**i, "at": at, "id": digest(f"{line}|{n}")[:40]} for n, i in enumerate(parse_message("sshd", row["eventMessage"]))]
            if senders:  # the SSH server was used: did it write anything itself, or only the system libraries around it?
                self.gap = "" if out or True in senders else MAC_GAP
            return out
        for path in ("/var/log/auth.log", "/var/log/secure"):
            if os.path.exists(path):
                self.name = path
                return self._tail(Path(path), now)
        self.name = "systemd journal"
        text = _run(["journalctl", "-o", "json", "--no-pager", "--since", f"@{int(self.since.timestamp())}", "SYSLOG_FACILITY=4", "+", "SYSLOG_FACILITY=10"])
        out = []
        for line in text.splitlines():
            row = json.loads(line)
            message = row.get("MESSAGE")
            if isinstance(message, str):
                at = datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"]) / 1e6, UTC).isoformat()
                out += [{**i, "at": at, "id": digest(f"{row['__CURSOR']}|{n}")[:40]}
                        for n, i in enumerate(parse_message(row.get("SYSLOG_IDENTIFIER", ""), message))]
        return out

    def _tail(self, path: Path, now: datetime) -> list[dict]:
        if path.stat().st_size < self.offset:
            self.offset = 0  # rotated
        with path.open("rb") as f:
            f.seek(self.offset)
            data = f.read(20_000_000)
        end = data.rfind(b"\n") + 1  # leave a half-written line for next time
        items = []
        for raw in data[:end].splitlines(keepends=True):
            # The same line can legitimately appear twice; its place in the file tells the two apart.
            items += [{**i, "id": digest(f"{i['id']}|{self.offset}")[:40]} for i in parse_syslog([raw.decode(errors="replace").rstrip()], now)]
            self.offset += len(raw)
        return items


# ---- accounts, open ports and startup items ----------------------------------------------------------

_NO_LOGIN = ("nologin", "false", "sync", "halt", "shutdown")
_STARTUP_DIRS = {
    "Linux": ["/etc/systemd/system", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/crontab", "/etc/rc.local",
              "/var/spool/cron", "~/.config/systemd/user", "~/.config/autostart"],
    "Darwin": ["/Library/LaunchDaemons", "/Library/LaunchAgents", "~/Library/LaunchAgents"],
    "Windows": ["~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", "C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"]}


def parse_proc_tcp(text: str) -> set[int]:
    """Listening ports other computers can reach, from the format of /proc/net/tcp and tcp6."""
    ports = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) > 3 and parts[3] == "0A":
            address, _, port = parts[1].partition(":")
            local = address.endswith("7F") if len(address) == 8 else address in ("0" * 24 + "01000000",) or (address.startswith("0" * 16 + "FFFF0000") and address.endswith("7F"))
            if not local:
                ports.add(int(port, 16))
    return ports


def parse_netstat(text: str) -> set[int]:
    """Windows translates the word LISTENING, so this looks at the empty remote address instead."""
    ports = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].upper() == "TCP" and parts[2] in ("0.0.0.0:0", "[::]:0"):  # noqa: S104 - text to compare, nothing is opened
            address, _, port = parts[1].rpartition(":")
            if port.isdigit() and address not in ("[::1]",) and not address.startswith("127."):
                ports.add(int(port))
    return ports


def parse_lsof(text: str) -> set[int]:
    ports = set()
    for line in text.splitlines():
        address, _, port = line[1:].rpartition(":")
        if line.startswith("n") and port.isdigit() and not address.startswith("127.") and address != "[::1]":
            ports.add(int(port))
    return ports


class Inventory:
    """Every reader here only reads. A part that cannot be read is sent as unknown, never as empty."""

    def __init__(self, system: str = ""):
        self.system = system or platform.system()

    def read(self) -> dict:
        out: dict = {}
        for name in ("accounts", "ports", "startup"):
            try:
                out[name] = getattr(self, name)()
            except (OSError, subprocess.SubprocessError, ValueError, ImportError):
                out[name] = None
        return out

    def accounts(self) -> list[str]:
        if self.system == "Windows":
            text = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                         "[Console]::OutputEncoding=[Text.Encoding]::UTF8;Get-LocalUser|Where-Object Enabled|ForEach-Object Name"])
            return sorted({x.strip() for x in text.splitlines() if x.strip()})[:500]
        import pwd
        return sorted({u.pw_name for u in pwd.getpwall() if not u.pw_shell.endswith(_NO_LOGIN) and not u.pw_name.startswith("_")})[:500]

    def ports(self) -> list[int]:
        highest = 49152  # above this, programs get a random port for a short time
        if self.system == "Windows":
            found = parse_netstat(_run(["netstat", "-an"]))
        elif self.system == "Darwin":
            found = parse_lsof(_run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"]))
        else:
            found = set()
            for name in ("/proc/net/tcp", "/proc/net/tcp6"):
                if os.path.exists(name):
                    found |= parse_proc_tcp(Path(name).read_text())
            with contextlib.suppress(OSError, ValueError):
                highest = int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
        return sorted(p for p in found if p < highest)[:500]

    def startup(self) -> list[dict]:
        found: dict[str, str] = {}
        for place in _STARTUP_DIRS.get(self.system, []):
            root = Path(place).expanduser()
            paths = [root] if root.is_file() else []
            if root.is_dir():
                for folder, _, names in os.walk(root, followlinks=False):
                    paths += [Path(folder) / n for n in names]
            for path in paths:
                with contextlib.suppress(OSError):  # some places are for administrators only
                    if path.name in ("desktop.ini", ".placeholder"):
                        continue
                    # A link is what switches a service on, so its target is what matters.
                    found[str(path)] = digest(os.readlink(path)) if path.is_symlink() else hash_file(path)
        if self.system == "Windows":
            found.update(self._registry())
        return [{"name": n[:300], "sha256": h} for n, h in sorted(found.items())][:1000]

    @staticmethod
    def _registry() -> dict[str, str]:
        import winreg  # type: ignore[import-not-found]
        found = {}
        for hive, short in ((winreg.HKEY_LOCAL_MACHINE, "HKLM"), (winreg.HKEY_CURRENT_USER, "HKCU")):  # type: ignore[attr-defined]
            for key in ("Run", "RunOnce"):
                with contextlib.suppress(OSError), winreg.OpenKey(hive, rf"Software\Microsoft\Windows\CurrentVersion\{key}") as handle:  # type: ignore[attr-defined]
                    for n in range(winreg.QueryInfoKey(handle)[1]):  # type: ignore[attr-defined]
                        name, value, _ = winreg.EnumValue(handle, n)  # type: ignore[attr-defined]
                        found[f"{short} {key}: {name}"] = digest(str(value))
        return found


# ---- watched files ---------------------------------------------------------------------------------

def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Vault:
    """Copies of watched files, kept only on this computer, so an approved version can be put back."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def path(self, sha: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("bad hash")
        return self.folder / sha

    def keep(self, source: Path, sha: str) -> bool:
        """True if the vault holds exactly this content afterwards."""
        target = self.path(sha)
        if target.exists():
            return True
        fd, tmp = tempfile.mkstemp(dir=self.folder)
        os.close(fd)
        try:
            shutil.copyfile(source, tmp)
            if hash_file(Path(tmp)) != sha:  # it changed while we copied
                return False
            os.replace(tmp, target)
            return True
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    def prune(self, wanted: set[str]) -> None:
        for item in self.folder.iterdir():
            if re.fullmatch(r"[0-9a-f]{64}", item.name) and item.name not in wanted:
                item.unlink()


class Watcher:
    def __init__(self, folders: list[Path], vault: Vault, access: dict | None = None):
        self.folders, self.vault = folders, vault
        # Who could read each file when it was last seen: permission bits, owner, group. Stays on this computer.
        self.access = {} if access is None else access
        self.known: dict[str, dict] = {}
        self.cache: dict[str, tuple] = {}
        self.truncated = False
        self.lock = threading.Lock()

    def scan(self) -> dict[str, dict]:
        """Every regular file under the watched folders. Links are skipped, so a link cannot lead outside."""
        found: dict[str, dict] = {}
        self.truncated = False
        for folder in self.folders:
            for root, dirs, names in os.walk(folder, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(root, d)))
                for name in sorted(names):
                    path = Path(root) / name
                    if len(found) >= MAX_FILES:
                        self.truncated = True
                        return found
                    with contextlib.suppress(OSError):
                        if path.is_symlink() or not path.is_file():
                            continue
                        st = path.stat()
                        self.access[str(path)] = [st.st_mode & 0o777, st.st_uid, st.st_gid]
                        stamp = (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
                        old = self.cache.get(str(path))
                        if old and old[0] == stamp:
                            found[str(path)] = old[1]
                            continue
                        sha = hash_file(path)
                        kept = st.st_size <= MAX_COPY and self.vault.keep(path, sha)
                        found[str(path)] = {"path": str(path), "sha256": sha, "size": st.st_size, "restorable": kept}
                        self.cache[str(path)] = (stamp, found[str(path)])
        return found

    def changes(self) -> list[dict]:
        with self.lock:
            now = self.scan()
            out = [f for p, f in now.items() if self.known.get(p, {}).get("sha256") != f["sha256"]]
            if not self.truncated:  # a cut-off scan cannot tell "deleted" from "not reached"
                out += [{"path": p, "sha256": None, "size": 0, "restorable": False} for p in self.known if p not in now]
            return out

    def confirm(self, sent: list[dict]) -> None:
        """Remember only what the server accepted, so nothing is lost if it was unreachable."""
        for f in sent:
            if f["sha256"] is None:
                self.known.pop(f["path"], None)
            else:
                self.known[f["path"]] = f

    def allowed(self, text: str) -> Path:
        """The path must sit inside a watched folder, without passing through any link."""
        path = Path(text)
        for folder in self.folders:
            if path.is_absolute() and ".." not in path.parts and folder in path.parents and path.parent.resolve() == path.parent and not path.is_symlink():
                return path
        raise PermissionError("That path is not inside a watched folder.")


class Tasks:
    """The complete list of things this sensor does when asked."""

    def __init__(self, watcher: Watcher, vault: Vault, state: dict, save, allow_restore: bool):
        self.watcher, self.vault, self.state, self.save, self.allow_restore = watcher, vault, state, save, allow_restore

    def run(self, kind: str, p: dict) -> dict:
        if kind == "inspect":
            path = self.watcher.allowed(p["path"])
            return {"sha256": hash_file(path) if path.exists() else None}
        if kind not in ("restore", "rollback"):
            raise PermissionError("This sensor does not know that task.")
        if not self.allow_restore:
            raise PermissionError("Restoring is switched off on this computer. Restart the sensor with --allow-restore.")
        done = self.state.setdefault("done", {})
        if p["key"] in done:
            return {**done[p["key"]], "replayed": True}
        result = self._restore(p) if kind == "restore" else self._rollback(p)
        done[p["key"]] = result
        self.save()
        return {**result, "replayed": False}

    def _restore(self, p: dict) -> dict:
        path = self.watcher.allowed(p["path"])
        source = self.vault.path(p["sha256"])
        if not source.exists() or hash_file(source) != p["sha256"]:
            raise FileNotFoundError("The approved copy is not on this computer, so nothing was changed.")
        before = hash_file(path) if path.exists() else None
        if before != p["expected_sha256"]:
            raise RuntimeError("The file changed after the approval, so nothing was changed.")
        if before and not self.vault.keep(path, before):
            raise OSError("The current file could not be saved first, so nothing was changed.")
        self.state.setdefault("snapshots", {})[p["snapshot_id"]] = {"path": str(path), "sha256": before}
        self.save()  # the way back is on disk before anything changes
        self._write(path, source, self.watcher.access.get(str(path)))
        return {"before": before, "after": hash_file(path)}

    def _rollback(self, p: dict) -> dict:
        snap = self.state.get("snapshots", {}).get(p["snapshot_id"])
        if snap is None:
            raise FileNotFoundError("This computer has no snapshot with that id.")
        path = self.watcher.allowed(snap["path"])
        before = hash_file(path) if path.exists() else None
        if snap["sha256"] is None:
            if before and not self.vault.keep(path, before):
                raise OSError("The current file could not be saved first, so nothing was changed.")
            path.unlink(missing_ok=True)
        else:
            self._write(path, self.vault.path(snap["sha256"]), self.watcher.access.get(str(path)))
        return {"before": before, "after": hash_file(path) if path.exists() else None}

    @staticmethod
    def _write(path: Path, source: Path, access: list | None = None) -> None:
        """Write next to the file, then swap it in, so a crash never leaves half a file.

        A deleted file comes back with the permissions it had. If those are unknown, only its owner can read it.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".aegis-")
        try:
            with os.fdopen(fd, "wb") as out, source.open("rb") as src:
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
            if path.exists():
                shutil.copymode(path, tmp)
                if hasattr(os, "chown"):
                    with contextlib.suppress(PermissionError):
                        os.chown(tmp, path.stat().st_uid, path.stat().st_gid)
            elif access:
                if hasattr(os, "chown"):
                    with contextlib.suppress(PermissionError):
                        os.chown(tmp, access[1], access[2])
                os.chmod(tmp, access[0] & 0o777)
            os.replace(tmp, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)


# ---- talking to AegisAI ----------------------------------------------------------------------------

class Refused(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kw):  # the key must never follow a redirect to another host
        return None


class Server:
    def __init__(self, url: str, key: str = ""):
        host = urllib.parse.urlparse(url)
        if host.scheme not in ("http", "https"):
            sys.exit("The server address must start with http:// or https://.")
        if host.scheme != "https" and host.hostname not in ("localhost", "127.0.0.1", "::1"):
            sys.exit("Use an https:// address for a server on another computer. Plain http would expose the key.")
        self.url, self.key = url.rstrip("/"), key
        handlers: list = [_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context())]
        if host.scheme != "https":
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 30) -> dict:
        request = urllib.request.Request(  # noqa: S310 - the scheme was checked above
            f"{self.url}/api/v1/sensor{path}", method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.key}", "User-Agent": f"aegis-sensor/{VERSION}"})
        try:
            with self.opener.open(request, timeout=timeout) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as err:
            try:
                message = json.loads(err.read())["error"]["message"]
            except (ValueError, KeyError, TypeError):
                message = f"The server answered {err.code}."
            if err.code in (401, 403):
                raise Refused(message) from err
            raise OSError(message) from err


def batches(items: list, size: int = 200):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def say(text: str) -> None:
    print(f"{datetime.now().strftime('%H:%M:%S')}  {text}", flush=True)


def check_folder(text: str) -> Path:
    folder = Path(text).expanduser().resolve()
    if not folder.is_dir():
        sys.exit(f"This folder does not exist: {folder}")
    if folder == Path(folder.anchor) or folder == Path.home().resolve():
        sys.exit("Choose a smaller folder than the whole disk or your whole home folder.")
    return folder


def autostart_text(system: str, allow_restore: bool) -> str:
    """Instructions only. The sensor never installs itself."""
    script, python, extra = Path(__file__).resolve(), sys.executable, "--allow-restore" if allow_restore else ""
    if system == "Windows":
        return ("Open PowerShell with 'Run as administrator' and run this one line:\n\n"
                f"  Register-ScheduledTask -TaskName 'AegisAI sensor' -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtLogOn) "
                f"-Action (New-ScheduledTaskAction -Execute '{python}' -Argument '\"{script}\" {extra}')\n\n"
                "To undo it:  Unregister-ScheduledTask -TaskName 'AegisAI sensor'")
    if system == "Darwin":
        return ("Save this as ~/Library/LaunchAgents/local.aegisai.sensor.plist, then run\n  launchctl load ~/Library/LaunchAgents/local.aegisai.sensor.plist\n\n"
                '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>Label</key><string>local.aegisai.sensor</string>'
                f"<key>ProgramArguments</key><array><string>{python}</string><string>{script}</string>{f'<string>{extra}</string>' if extra else ''}</array>"
                "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>")
    return ("Save this as ~/.config/systemd/user/aegis-sensor.service, then run\n  systemctl --user enable --now aegis-sensor\n\n"
            f"[Unit]\nDescription=AegisAI sensor\n\n[Service]\nExecStart={python} {script} {extra}\nRestart=on-failure\n\n[Install]\nWantedBy=default.target")


def main() -> None:
    ap = argparse.ArgumentParser(description="Reports real sign-ins and file changes from this computer to AegisAI.")
    ap.add_argument("--server", default=None, help="address of AegisAI (default http://localhost:8080)")
    ap.add_argument("--enroll", metavar="CODE", help="the one-time code shown in AegisAI under My systems")
    ap.add_argument("--watch", metavar="FOLDER", action="append", default=[], help="a folder to protect; repeat for more")
    ap.add_argument("--allow-restore", action="store_true", help="let an approved action put back an approved file")
    ap.add_argument("--log-file", help="read sign-ins from this log file instead of the system default")
    ap.add_argument("--history-hours", type=int, default=24, help="how far back to read sign-ins at first start (default 24)")
    ap.add_argument("--interval", type=float, default=5, help="seconds between checks (default 5)")
    ap.add_argument("--state", default=str(Path.home() / ".aegis-sensor"), help="where the key and file copies are kept")
    ap.add_argument("--no-inventory", action="store_true", help="do not report accounts, open ports and startup items")
    ap.add_argument("--show-autostart", action="store_true", help="print how to start the sensor with this computer, and stop")
    ap.add_argument("--once", action="store_true", help="report once and stop")
    args = ap.parse_args()
    if args.show_autostart:
        print(autostart_text(platform.system(), args.allow_restore))
        return

    home = Path(args.state).expanduser().resolve()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = home / "sensor.json"
    state: dict = json.loads(config.read_text()) if config.exists() else {}
    lock = threading.Lock()

    def save() -> None:
        with lock:
            fd, tmp = tempfile.mkstemp(dir=home)  # created readable by the owner only
            with os.fdopen(fd, "w") as f:
                json.dump(state, f)
            os.replace(tmp, config)

    server = Server(args.server or state.get("server") or "http://localhost:8080", state.get("key", ""))
    if args.enroll:
        try:
            reply = server.call("POST", "/enroll", {"code": args.enroll.strip(), "platform": f"{platform.system()} {platform.release()}"[:40], "version": VERSION})
        except (Refused, OSError) as err:
            sys.exit(f"Could not connect this computer: {err}")
        state.clear()
        state.update(server=server.url, key=reply["key"])
        server.key = reply["key"]
        save()
        say("This computer is connected.")
    if not state.get("key"):
        sys.exit("Not connected yet. In AegisAI open My systems, choose Connect a computer, and run the command it shows.")

    folders = [check_folder(f) for f in (args.watch or state.get("folders", []))]
    if any(home == f or f in home.parents or home in f.parents for f in folders):
        sys.exit("The sensor's own folder cannot be inside a watched folder.")
    state["folders"] = [str(f) for f in folders]
    since = datetime.fromisoformat(state["since"]) if state.get("since") else datetime.now(UTC) - timedelta(hours=args.history_hours)
    save()

    vault = Vault(home / "copies")
    watcher = Watcher(folders, vault, state.setdefault("access", {}))
    signins = SignIns(args.log_file, since)
    tasks = Tasks(watcher, vault, state, save, args.allow_restore)
    stop = threading.Event()
    say(f"Watching {len(folders)} folder{'' if len(folders) == 1 else 's'}. Restore is {'ON, after approval' if args.allow_restore else 'off'}. Press Ctrl+C to stop.")

    def listen() -> None:
        while not stop.is_set():
            try:
                for task in server.call("GET", "/tasks?wait=20", timeout=40)["tasks"]:
                    try:
                        result, ok = tasks.run(task["kind"], task["payload"]), True
                    except Exception as err:  # report every refusal instead of leaving the server waiting
                        result, ok = {"error": str(err)[:300]}, False
                    if task["kind"] != "inspect":
                        say(f"{task['kind'].capitalize()} {'done' if ok else 'refused: ' + result['error']}")
                    server.call("POST", f"/tasks/{task['id']}", {"ok": ok, "result": result})
            except Refused as err:
                say(str(err))
                stop.set()
            except (OSError, ValueError):
                stop.wait(3)

    if not args.once:
        threading.Thread(target=listen, daemon=True).start()
    first, offline = True, False
    inventory, listed = None if args.no_inventory else Inventory(), -1000.0
    pending: list[dict] = []
    try:
        while not stop.is_set():
            try:
                pending += signins.read()
                server.call("POST", "/heartbeat", {
                    "platform": f"{platform.system()} {platform.release()}"[:40], "version": VERSION, "folders": state["folders"],
                    "allow_restore": args.allow_restore, "sources": {"signins": signins.name, "error": signins.error}})
                while pending:
                    server.call("POST", "/signins", {"items": pending[:200]})
                    pending = pending[200:]
                if inventory and time.monotonic() - listed > 60:
                    try:
                        server.call("POST", "/inventory", inventory.read())
                        listed = time.monotonic()
                    except OSError as err:
                        if "Not Found" not in str(err):
                            raise
                        inventory = None  # an older AegisAI that does not know about this yet
                changed = watcher.changes()
                parts = list(batches(changed)) or ([[]] if first else [])
                for n, part in enumerate(parts):
                    wanted = server.call("POST", "/files", {"items": part, "truncated": watcher.truncated, "first": first and n == 0, "last": n == len(parts) - 1})["approved"]
                    watcher.confirm(part)
                    if n == len(parts) - 1:
                        keep = {f["sha256"] for f in watcher.known.values()} | set(wanted)
                        keep |= {s["sha256"] for s in state.get("snapshots", {}).values() if s["sha256"]}
                        vault.prune(keep)
                if first:
                    say(f"First report sent, files seen: {len(watcher.known)}. Approve them in AegisAI under My systems.")
                    if signins.error:
                        say(f"Sign-ins cannot be read: {signins.error}")
                        if platform.system() == "Windows":
                            say("Windows shows the Security log to administrators only. Open PowerShell with 'Run as administrator' and start the sensor there.")
                elif changed:
                    say(f"Changed files reported: {len(changed)}.")
                state["since"] = signins.since.isoformat()
                save()
                first = False
                if offline:
                    say("Connected again.")
                offline = False
            except Refused as err:
                say(str(err))
                break
            except OSError as err:
                if not offline:
                    say(f"AegisAI cannot be reached ({err}). Trying again until it answers.")
                offline = True
            if args.once:
                break
            stop.wait(args.interval)
    except KeyboardInterrupt:
        say("Stopped.")


if __name__ == "__main__":
    main()
