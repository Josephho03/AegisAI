"""The lab's rules for attacks that no single event gives away.

Each function takes events in time order and returns every hit as (events that show it, facts about it).
None of them touches the database, so the tests, the live pipeline and the attack builder share this code.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta
from typing import Any, NamedTuple

from ..util import plural
from .features import WINDOW, EventLike

SPRAY_ACCOUNTS = 5
PUSH_PROMPTS = 5
SCRAMBLED_FILES = 3
UPLOAD_BYTES = 50_000_000
SESSION_WINDOW = timedelta(hours=1)
APPROVED_DESTINATIONS = frozenset({"backup.northwind.invalid"})
# Longest look back that any rule here needs.
REACH = SESSION_WINDOW


class Hit(NamedTuple):
    events: list[Any]
    identity: str | None
    why: str
    facts: dict[str, Any]


def _by(events: Sequence[Any], key: str) -> dict[str, list[Any]]:
    groups: dict[str, list[Any]] = defaultdict(list)
    for e in events:
        value = e.identity_id if key == "identity" else e.fields.get(key)
        if value:
            groups[str(value)].append(e)
    return groups


def _minutes(events: Sequence[EventLike]) -> int:
    return max(1, round((events[-1].timestamp - events[0].timestamp).total_seconds() / 60))


def spray(events: Sequence[Any]) -> list[Hit]:
    """R-AUTH-02: one address fails on many accounts. Each account alone looks like a typing mistake."""
    hits = []
    for address, own in _by([e for e in events if e.event_type == "auth" and e.action == "login"], "source_ip").items():
        failed: list[Any] = []
        for e in own:
            failed = [f for f in failed if f.timestamp > e.timestamp - WINDOW]
            if e.outcome == "failure":
                failed.append(e)
            tried = {f.identity_id for f in failed}
            if e.outcome == "success" and len(tried) >= SPRAY_ACCOUNTS and e.identity_id not in tried:
                hits.append(Hit([*failed, e], e.identity_id, f"{address} failed on {len(tried)} different accounts in {plural(_minutes([*failed, e]), 'minute')}, "
                                "then signed in to another one at the first try.", {"address": address, "accounts_tried": len(tried)}))
                failed = []
    return hits


def pushes(events: Sequence[Any]) -> list[Hit]:
    """R-AUTH-03: many refused phone prompts, then one that was accepted."""
    hits = []
    for who, own in _by([e for e in events if e.action == "mfa_prompt"], "identity").items():
        refused: list[Any] = []
        for e in own:
            refused = [r for r in refused if r.timestamp > e.timestamp - WINDOW]
            if e.outcome == "denied":
                refused.append(e)
            elif e.outcome == "success":
                if len(refused) >= PUSH_PROMPTS:
                    hits.append(Hit([*refused, e], who, f"{len(refused)} sign-in prompts were refused within 10 minutes, then one was accepted.", {"prompts_refused": len(refused)}))
                refused = []
    return hits


def shared_sessions(events: Sequence[Any]) -> list[Hit]:
    """R-SESS-01: one session used from two addresses. A session belongs to one browser."""
    hits = []
    for session, own in _by([e for e in events if e.event_type in ("auth", "file_access")], "session").items():
        first = own[0]
        moved = [e for e in own if e.fields.get("source_ip") != first.fields.get("source_ip") and e.timestamp - first.timestamp <= SESSION_WINDOW]
        if moved:
            hits.append(Hit([first, *moved], first.identity_id, f"Session {session} was opened at {first.fields.get('source_ip')} and then used from {moved[0].fields.get('source_ip')}, "
                            "with no new sign-in.", {"session": session, "opened_at": first.fields.get("source_ip"), "used_from": moved[0].fields.get("source_ip")}))
    return hits


def scrambled(events: Sequence[Any]) -> list[Hit]:
    """R-FILE-03: several documents turn unreadable together. People edit files; they do not do this to them."""
    bad = [e for e in events if e.event_type == "integrity" and e.outcome == "mismatch" and e.fields.get("readable") is False]
    for last in reversed(bad):
        near = [e for e in bad if last.timestamp - WINDOW < e.timestamp <= last.timestamp]
        names = sorted({str(e.fields.get("resource")) for e in near})
        if len(names) >= SCRAMBLED_FILES:
            ids = {e.identity_id for e in near if e.identity_id}
            return [Hit(near, ids.pop() if len(ids) == 1 else None, f"{len(names)} documents became unreadable within {plural(_minutes(near), 'minute')}. Their contents now look like random characters.",
                        {"files": names, "changes": [c for e in near for c in e.fields.get("changes", [])][:8]})]
    return []


def uploads(events: Sequence[Any]) -> list[Hit]:
    """R-EXFIL-01: a lot of data goes to an address nobody approved."""
    hits = []
    outgoing = [e for e in events if e.event_type == "network" and e.action == "upload" and e.fields.get("destination") not in APPROVED_DESTINATIONS]
    for who, own in _by(outgoing, "identity").items():
        for i in range(len(own)):
            window = [e for e in own[i:] if e.timestamp - own[i].timestamp <= WINDOW]
            size = sum(int(e.fields.get("bytes", 0)) for e in window)
            if size >= UPLOAD_BYTES:
                place = window[0].fields.get("destination")
                hits.append(Hit(window, who, f"{size // 1_000_000} MB went to {place} within 10 minutes. That address is not on the approved list.", {"megabytes": size // 1_000_000, "destination": place}))
                break
    return hits


def new_accounts(events: Sequence[Any]) -> list[Hit]:
    """R-ACCT-01: an account was made without a change ticket."""
    return [Hit([e], e.identity_id, f"An account with the {e.fields.get('role', 'user')} role was created, and no ticket asks for it.", {"role": e.fields.get("role"), "from": e.fields.get("source_ip")})
            for e in events if e.event_type == "account_change" and e.action == "create" and not e.fields.get("change_ticket")]


def foreign_scripts(events: Sequence[Any]) -> list[Hit]:
    """R-WEB-01: a page loads code from an address that is not in its approved copy."""
    return [Hit([e], None, f"The page now loads {', '.join(e.fields['new_scripts'])}, which is not in the approved version.", {"new_scripts": e.fields["new_scripts"], "changes": e.fields.get("changes", [])})
            for e in events if e.event_type == "integrity" and e.outcome == "mismatch" and e.fields.get("new_scripts")]


# rule id -> (function, incident type, title, system it is about)
RULES: dict[str, tuple[Any, str, str, str]] = {
    "R-AUTH-02": (spray, "password_spray", "One address tried many accounts, then got into one", "asset-identity"),
    "R-AUTH-03": (pushes, "mfa_fatigue", "Sign-in prompt accepted after many refusals", "asset-identity"),
    "R-SESS-01": (shared_sessions, "session_theft", "One session used from two places", "asset-identity"),
    "R-ACCT-01": (new_accounts, "rogue_account", "Account created without a ticket", "asset-identity"),
    "R-FILE-03": (scrambled, "ransomware", "Many documents became unreadable at once", "asset-documents"),
    "R-EXFIL-01": (uploads, "data_theft", "Large upload to an unapproved address", "asset-documents"),
    "R-WEB-01": (foreign_scripts, "web_skimmer", "Payment page loads an unapproved script", "asset-checkout"),
}
