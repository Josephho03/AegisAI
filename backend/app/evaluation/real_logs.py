"""Runs the live sensor parser and the live sign-in rules on real recorded attacks.

The logs are public research data (loghub, ISSRE 2023), downloaded when the benchmark runs and not
stored in this repository. They carry no labels, so this reports what was found, not an accuracy.
"""

from __future__ import annotations

import hashlib
import importlib.util
from collections import defaultdict
from datetime import datetime
from types import ModuleType, SimpleNamespace
from typing import Any

import httpx

from ..config import get_settings
from ..detection.host import ATTACK_FAILURES, scan
from ..util import DomainError, utcnow

BASE = "https://raw.githubusercontent.com/logpai/loghub/master"
LOGS = {"OpenSSH server": f"{BASE}/OpenSSH/OpenSSH_2k.log", "Linux server": f"{BASE}/Linux/Linux_2k.log"}


def load_sensor() -> ModuleType:
    spec = importlib.util.spec_from_file_location("aegis_sensor", get_settings().sensor_dir / "aegis_sensor.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fetch(url: str) -> bytes:
    try:
        r = httpx.get(url, timeout=30)
        r.raise_for_status()
    except httpx.HTTPError as err:
        raise DomainError(503, "download_failed", "The public logs could not be downloaded. This benchmark needs an internet connection.") from err
    return r.content


def measure(data: bytes) -> dict[str, Any]:
    sensor, lines = load_sensor(), data.decode(errors="replace").splitlines()
    # The sign-in lines a person would find with a plain text search, to see what the parser misses.
    expected = [x for x in lines if ": Failed password" in x or ": Accepted " in x or ("sshd(pam_unix)" in x and "authentication failure" in x)
                or "message repeated" in x and "Failed password" in x]
    items = sensor.parse_syslog(lines, utcnow())
    matched = sum(bool(sensor.parse_syslog([x], utcnow())) for x in expected)
    by_source: dict[str, list[Any]] = defaultdict(list)
    for i in items:
        by_source[i["source_ip"]].append(SimpleNamespace(timestamp=datetime.fromisoformat(i["at"]), outcome=i["outcome"], account=i["user"]))
    rows: list[dict[str, Any]] = []
    for ip, events in by_source.items():
        events.sort(key=lambda e: e.timestamp)
        attack, wins = scan(events)
        failures = sum(e.outcome == "failure" for e in events)
        rows.append({"source": ip, "failures": failures, "successes": len(events) - failures, "accounts": len({e.account for e in events}),
                     "flagged": "possible break-in" if wins else "password guessing" if attack else ""})
    rows.sort(key=lambda r: -r["failures"])
    total = sum(r["failures"] for r in rows)
    return {"lines": len(lines), "signin_lines": len(expected), "signin_lines_parsed": matched, "signins": len(items), "failures": total,
            "successes": len(items) - total, "sources": len(rows), "sources_flagged": sum(bool(r["flagged"]) for r in rows),
            "failures_from_flagged": sum(r["failures"] for r in rows if r["flagged"]),
            "unflagged_max_failures": max((r["failures"] for r in rows if not r["flagged"]), default=0),
            "top": rows[:10], "sha256": hashlib.sha256(data).hexdigest()}


def _mask(source: str) -> str:
    """The addresses are old and may belong to someone else today, so the last part is not shown."""
    parts = source.split(".")
    return ".".join([*parts[:3], "x"]) if len(parts) == 4 and all(p.isdigit() for p in parts) else source[:24]


def timeline(data: bytes) -> dict[str, Any]:
    """Every sign-in in order, and the moment the live rule would have raised its alarm for that address."""
    sensor = load_sensor()
    items = sorted(sensor.parse_syslog(data.decode(errors="replace").splitlines(), utcnow()), key=lambda i: datetime.fromisoformat(i["at"]))
    seen: dict[str, list[Any]] = defaultdict(list)
    flagged: set[str] = set()
    start, rows = datetime.fromisoformat(items[0]["at"]) if items else utcnow(), []
    for i in items:
        ip, at = i["source_ip"], datetime.fromisoformat(i["at"])
        seen[ip].append(SimpleNamespace(timestamp=at, outcome=i["outcome"], account=i["user"]))
        alarm = ""
        if ip not in flagged:
            attack, wins = scan(seen[ip])
            alarm = "possible break-in" if wins else "password guessing" if attack else ""
            if alarm:
                flagged.add(ip)
        rows.append({"t": int((at - start).total_seconds()), "source": _mask(ip), "user": i["user"][:40], "ok": i["outcome"] == "success", "alarm": alarm})
    return {"events": rows, "seconds": rows[-1]["t"] if rows else 0}


def run() -> dict[str, Any]:
    raw = {name: fetch(url) for name, url in LOGS.items()}
    return {
        "logs": {name: measure(data) for name, data in raw.items()}, "timelines": {name: timeline(data) for name, data in raw.items()}, "rule_failures": ATTACK_FAILURES,
        "source": "loghub by Zhu, He, He, Liu and Lyu, ISSRE 2023, https://github.com/logpai/loghub",
        "method": "The same parser the sensor uses and the same rules My systems uses, on two 2,000-line samples of real server logs.",
        "limitations": "These logs have no labels saying which addresses were attackers, so this is not an accuracy figure. A slow attack that stays under the limit is not flagged."}
