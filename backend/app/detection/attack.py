"""What each built-in detector looks for, mapped to the public catalogues defenders share.

Technique names and tactics come from attack.json, which scripts/attack_data.py copies from MITRE's release.
A mapping says "this detector sees evidence of that technique", never "the technique is fully covered".
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

# From MITRE ATLAS 5.6.0, the companion catalogue for attacks on AI systems. ATT&CK has no entry for these.
ATLAS = {"AML.T0051.001": {"name": "LLM Prompt Injection: Indirect", "url": "https://atlas.mitre.org/techniques/AML.T0051.001"}}


@dataclass(frozen=True)
class Detector:
    id: str
    title: str
    scope: str  # lab | live
    kind: str  # rule | model
    looks_for: str
    techniques: tuple[str, ...]
    misses: str
    opens_incident: bool = True


DETECTORS = tuple(Detector(*d) for d in (
    ("R-AUTH-01", "Many failed sign-ins followed by success", "lab", "rule", "At least 5 failures and then a success for one account within 10 minutes.",
     ("T1110.001", "T1078"), "Guessing spread over hours, or over many accounts with one try each."),
    ("R-ACCESS-01", "Repeated denied document requests", "lab", "rule", "Several refused requests by one account within 10 minutes.",
     ("T1213",), "Someone who only opens documents they are already allowed to read.", False),
    ("R-CFG-01", "Configuration differs from its approved version", "lab", "rule", "The SHA-256 of the portal's settings no longer equals the approved one.",
     ("T1685", "T1556.006"), "Changes made in memory that never reach the file."),
    ("R-FILE-01", "Protected document used by an unapproved account", "lab", "rule", "A successful read or write by an account that is not on the approved list.",
     ("T1213",), "Misuse by an approved account."),
    ("R-FILE-02", "Protected document differs from its approved copy", "lab", "rule", "The SHA-256 of a protected document no longer equals the approved one.",
     ("T1565.001",), "A change that is reverted before the next check."),
    ("M-IFOREST-01", "Unusual activity for a normal 10-minute window", "lab", "model", "An Isolation Forest trained on ordinary synthetic activity scores each account's last 10 minutes.",
     ("T1078",), "Slow, normal-looking misuse. About half of its alerts are false in our benchmark.", False),
    ("C-INJECT-01", "Text tries to instruct the AI agent", "lab", "model", "A text classifier rates each ticket for instruction-like wording aimed at an AI.",
     ("AML.T0051.001",), "New wording. This is a warning only: the policy gateway is what stops the action."),
    ("R-HOST-01", "Password guessing from one address", "live", "rule", "10 or more failed sign-ins from one address within 10 minutes.",
     ("T1110.001", "T1110.003"), "Slow guessing under the limit, or guessing spread over many addresses."),
    ("R-HOST-02", "Sign-in succeeded after repeated failures", "live", "rule", "5 or more failures from one address and then a success within 10 minutes.",
     ("T1110.001", "T1078.003"), "An attacker who already knows the password."),
    ("R-HOST-03", "First sign-in from a new address", "live", "rule", "A known account signs in from an address it never used before.",
     ("T1078",), "Sign-ins relayed through an address the person has used.", False),
    ("R-HOST-10", "An approved file changed or disappeared", "live", "rule", "The SHA-256 of an approved file is different, or the file is gone.",
     ("T1565.001", "T1485", "T1486"), "Files outside the folders you watch."),
    ("R-HOST-11", "New file in a watched folder", "live", "rule", "A file that was not there when the folder was approved.",
     ("T1105",), "Files outside the folders you watch.", False),
    ("R-HOST-20", "New account on a computer", "live", "rule", "A local account that was not there when the computer was approved.",
     ("T1136.001",), "Changes to an account that already existed."),
    ("R-HOST-21", "New port open to the network", "live", "rule", "A program starts accepting connections on a port that was not open before.",
     ("T1133",), "Connections going out, and ports in the temporary range."),
    ("R-HOST-22", "New or changed startup item", "live", "rule", "A service, scheduled job or autostart entry that is new or different.",
     ("T1543.002", "T1053.003", "T1547.001"), "Places outside the list the sensor reads, such as kernel modules."),
    ("R-REPO-01", "Repository protection changed", "live", "rule", "GitHub reports different security settings from the ones a person approved.",
     ("T1685",), "Changes to code, which need review instead."),
    ("M-HOST-01", "An unusual hour for this computer", "live", "model", "Compares sign-ins this hour with the same computer's own past, after 72 active hours.",
     ("T1110",), "Anything during the learning period, and activity that grows slowly.", False),
))
BY_ID = {d.id: d for d in DETECTORS}


@lru_cache
def catalogue() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "attack.json").read_text())


def technique(tid: str) -> dict[str, Any] | None:
    found = catalogue()["techniques"].get(tid)
    if found:
        return {"id": tid, "framework": "ATT&CK", **found}
    atlas = ATLAS.get(tid)
    return {"id": tid, "framework": "ATLAS", "tactics": [], **atlas} if atlas else None


def techniques_for(detector: str, explanation: dict[str, Any] | None = None) -> list[str]:
    if detector in BY_ID:
        return list(BY_ID[detector].techniques)
    own = (explanation or {}).get("technique")
    return [own] if own else []
