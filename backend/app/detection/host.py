"""Detection for real systems.

The lab's Isolation Forest learned from synthetic office activity, so it is not used here. These are
explicit rules, plus a baseline each computer learns from its own history. An Isolation Forest was tried for
that baseline and dropped: it cannot split on a feature that never varied, so it missed the very first attack.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta
from typing import Any

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Baseline, Detection, Event, HostFile, Incident, IncidentEvidence
from ..policies.gateway import scope_entry
from ..util import new_id, plural, utcnow

VERSION = "host-rules-2"
WINDOW = timedelta(minutes=10)
ATTACK_FAILURES = 10
BREAKIN_FAILURES = 5
SLOW_FAILURES = 20  # from one address in a day, for guessing that stays under the limit above
SPREAD_ADDRESSES = 5  # different addresses that fail on one account within an hour
MAX_EVIDENCE = 40
LEARN_HOURS = 72
TITLES = {
    "login_attack": "Password guessing against {asset}",
    "host_account_compromise": "Sign-in to {who} on {asset} after repeated failures",
    "host_file_change": "Approved files changed on {asset}",
    "repo_exposure": "Security settings changed on {asset}",
    "host_inventory_change": "Something new on {asset}",
    "rule_match": "{rule}",
}
NEW_ITEMS = {"account": ("R-HOST-20", "New account on this computer"), "port": ("R-HOST-21", "New port open to the network"),
             "startup": ("R-HOST-22", "New or changed startup item")}
LEVELS = ("low", "medium", "high", "critical")
FEATURES = ("failed sign-ins", "successful sign-ins", "different accounts tried", "different source addresses")


def scan(window: list[Any]) -> tuple[list[Any], list[tuple[Any, list[Any]]]]:
    """The sign-in rules for one address, in time order. The benchmark on public logs runs this same function."""
    attack: list[Any] = []
    wins: list[tuple[Any, list[Any]]] = []
    recent: deque[Any] = deque()
    for e in window:
        while recent and recent[0].timestamp <= e.timestamp - WINDOW:
            recent.popleft()
        if e.outcome == "failure":
            recent.append(e)
            if len(recent) >= ATTACK_FAILURES and len(recent) > len(attack):
                attack = list(recent)
        elif len(recent) >= BREAKIN_FAILURES:
            wins.append((e, list(recent)))
    return attack, wins


def _sample(ids: list[str]) -> list[str]:
    return ids if len(ids) <= MAX_EVIDENCE else ids[:10] + ids[-(MAX_EVIDENCE - 10):]


def _put(db: Session, workspace_id: str, asset_id: str, detector: str, subject: str, **kw: Any) -> Detection:
    """An attack that goes on updates its detection instead of adding a new one for every report."""
    old = db.scalar(select(Detection).where(
        Detection.workspace_id == workspace_id, Detection.asset_id == asset_id, Detection.detector == detector,
        Detection.explanation["subject"].astext == subject, Detection.created_at > utcnow() - WINDOW)
        .order_by(Detection.created_at.desc()).limit(1))
    explanation = {**kw.pop("explanation"), "subject": subject}
    if old:
        old.explanation, old.event_ids = explanation, _sample(list(dict.fromkeys([*old.event_ids, *kw["event_ids"]])))
        return old
    kw["event_ids"] = _sample(kw["event_ids"])
    row = Detection(id=new_id("det"), created_at=utcnow(), workspace_id=workspace_id, asset_id=asset_id, detector=detector,
                    **{"detector_version": VERSION, "kind": "rule", **kw}, explanation=explanation)
    db.add(row)
    db.flush()
    return row


def detect(db: Session, workspace_id: str, events: list[Event]) -> list[Detection]:
    found: list[Detection] = []
    for e in events:
        if e.event_type == "integrity" and e.outcome == "mismatch":
            word = "is gone" if e.action == "deleted" else "no longer matches its approved version"
            found.append(_put(db, workspace_id, e.asset_id, "R-HOST-10", e.fields["resource"], incident_type="host_file_change", event_ids=[e.id],
                              title="Approved file " + ("deleted" if e.action == "deleted" else "changed"),
                              explanation={"why": f"{e.fields['path']} {word}."}))
        elif e.event_type == "integrity" and e.action == "created":
            found.append(_put(db, workspace_id, e.asset_id, "R-HOST-11", e.fields["resource"], incident_type=None, event_ids=[e.id],
                              title="New file in a watched folder", explanation={"why": f"{e.fields['path']} was not there when the folder was approved."}))
        elif e.event_type == "inventory" and e.outcome == "mismatch":
            detector, title = NEW_ITEMS[e.fields["kind"]]
            found.append(_put(db, workspace_id, e.asset_id, detector, e.fields["resource"], incident_type="host_inventory_change", event_ids=[e.id],
                              title=title, explanation={"why": f"{e.fields['label']} was not there when a person approved this computer."
                                                        if e.action != "startup_changed" else f"{e.fields['label']} is different from the approved one."}))
        elif e.event_type == "posture":
            found.append(_put(db, workspace_id, e.asset_id, "R-REPO-01", e.id, incident_type="repo_exposure", event_ids=[e.id],
                              title="Repository settings differ from the approved ones",
                              explanation={"why": "GitHub now reports different settings from the ones a person approved.", "changes": e.fields["changes"]}))
    found += _signins(db, workspace_id, [e for e in events if e.event_type == "auth"])
    db.flush()
    return found


def _signins(db: Session, workspace_id: str, events: list[Event]) -> list[Detection]:
    found: list[Detection] = []
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        groups[(e.asset_id, e.fields["source_ip"])].append(e)
    for (asset_id, ip), fresh in groups.items():
        start, end = min(e.timestamp for e in fresh) - WINDOW, max(e.timestamp for e in fresh)
        window = list(db.scalars(select(Event).where(
            Event.workspace_id == workspace_id, Event.asset_id == asset_id, Event.event_type == "auth", Event.fields["source_ip"].astext == ip,
            Event.timestamp >= start, Event.timestamp <= end).order_by(Event.timestamp, Event.id)))
        place = "at the keyboard" if ip == "local" else f"from {ip}"
        attack, wins = scan(window)
        lost: dict[str, tuple[Event, list[Event]]] = {}
        for win, failures in wins:
            if win.identity_id:
                lost.setdefault(win.identity_id, (win, failures))
        for who, (win, failures) in lost.items():
            found.append(_put(db, workspace_id, asset_id, "R-HOST-02", f"{who}|{ip}", identity_id=who, incident_type="host_account_compromise",
                              event_ids=[x.id for x in failures] + [win.id], title="A sign-in succeeded after repeated failures",
                              explanation={"why": f"{len(failures)} failed sign-ins {place} within 10 minutes, then one worked for {win.fields['account']}.", "source_ip": ip}))
        if attack:
            total, tried = sum(x.outcome == "failure" for x in window), Counter(x.fields["account"] for x in attack)
            found.append(_put(db, workspace_id, asset_id, "R-HOST-01", ip, incident_type="login_attack", event_ids=[x.id for x in attack],
                              title="Many failed sign-ins from one address",
                              explanation={"why": f"{len(attack)} failed sign-ins {place} within 10 minutes ({total} in this report). Accounts tried: {', '.join(a for a, _ in tried.most_common(5))}.", "source_ip": ip}))
        for e in (x for x in fresh if x.outcome == "success" and ip != "local" and x.identity_id):
            earlier = set(db.scalars(select(Event.fields["source_ip"].astext).where(
                Event.workspace_id == workspace_id, Event.identity_id == e.identity_id, Event.outcome == "success", Event.timestamp < e.timestamp)))
            if len(earlier) >= 1 and ip not in earlier:
                found.append(_put(db, workspace_id, asset_id, "R-HOST-03", f"{e.identity_id}|{ip}", identity_id=e.identity_id, incident_type=None, event_ids=[e.id],
                                  title="First sign-in from this address", explanation={"why": f"{e.fields['account']} has never signed in {place} before.", "source_ip": ip}))
        if not attack and ip != "local" and any(x.outcome == "failure" for x in fresh):
            day = list(db.scalars(select(Event).where(
                Event.workspace_id == workspace_id, Event.asset_id == asset_id, Event.event_type == "auth", Event.outcome == "failure",
                Event.fields["source_ip"].astext == ip, Event.timestamp > end - timedelta(days=1), Event.timestamp <= end).order_by(Event.timestamp, Event.id)))
            if len(day) >= SLOW_FAILURES:
                hours = max(1, round((day[-1].timestamp - day[0].timestamp).total_seconds() / 3600))
                found.append(_put(db, workspace_id, asset_id, "R-HOST-04", ip, incident_type="login_attack", event_ids=[x.id for x in day],
                                  title="Slow password guessing from one address",
                                  explanation={"why": f"{len(day)} failed sign-ins {place} over {plural(hours, 'hour')}, never {ATTACK_FAILURES} within 10 minutes. Guessing this patiently is meant to stay unnoticed.", "source_ip": ip}))
    found += _spread(db, workspace_id, [e for e in events if e.outcome == "failure" and e.fields["source_ip"] != "local"])
    for asset_id in {a for a, _ in groups}:
        found += _learned(db, workspace_id, asset_id, [e for (a, _), es in groups.items() if a == asset_id for e in es])
    return found


def _spread(db: Session, workspace_id: str, failures: list[Event]) -> list[Detection]:
    """One account, many addresses: how rented networks of hacked computers guess, because each address alone looks harmless."""
    found = []
    for asset_id, account in {(e.asset_id, e.fields["account"]) for e in failures}:
        last = max(e.timestamp for e in failures if (e.asset_id, e.fields["account"]) == (asset_id, account))
        hour = list(db.scalars(select(Event).where(
            Event.workspace_id == workspace_id, Event.asset_id == asset_id, Event.event_type == "auth", Event.outcome == "failure", Event.fields["account"].astext == account,
            Event.fields["source_ip"].astext != "local", Event.timestamp > last - timedelta(hours=1), Event.timestamp <= last).order_by(Event.timestamp, Event.id)))
        addresses = Counter(e.fields["source_ip"] for e in hour)
        if len(addresses) >= SPREAD_ADDRESSES:
            found.append(_put(db, workspace_id, asset_id, "R-HOST-05", account, incident_type="login_attack", event_ids=[x.id for x in hour],
                              title="One account guessed from many addresses",
                              explanation={"why": f"{plural(len(hour), 'failed sign-in')} for {account} from {len(addresses)} different addresses within an hour.", "addresses": [a for a, _ in addresses.most_common(10)]}))
    return found


def hourly(events: list[Any]) -> dict[Any, list[float]]:
    hours: dict[Any, list[Any]] = defaultdict(list)
    for e in events:
        hours[e.timestamp.replace(minute=0, second=0, microsecond=0)].append(e)
    return {h: [float(sum(e.outcome == "failure" for e in es)), float(sum(e.outcome == "success" for e in es)),
                float(len({e.fields["account"] for e in es})), float(len({e.fields["source_ip"] for e in es}))] for h, es in hours.items()}


def _learned(db: Session, workspace_id: str, asset_id: str, fresh: list[Event]) -> list[Detection]:
    """Compares this hour with the same computer's own past. Quiet until it has seen enough active hours."""
    if not fresh:
        return []
    now = max(e.timestamp for e in fresh).replace(minute=0, second=0, microsecond=0)
    history = hourly(list(db.scalars(select(Event).where(
        Event.workspace_id == workspace_id, Event.asset_id == asset_id, Event.event_type == "auth", Event.timestamp > now - timedelta(days=30),
        Event.timestamp < now + timedelta(hours=1)))))
    current = history.pop(now, None)
    if current is None or len(history) < LEARN_HOURS:
        return []
    # Distance from the usual value in robust units. The floor keeps a computer that has always been quiet
    # from alarming at the first small change, and still sees a kind of activity it has never had before.
    past = np.log1p(np.array(list(history.values())))
    middle = np.median(past, axis=0)
    spread = np.maximum(1.4826 * np.median(np.abs(past - middle), axis=0), 0.5)
    usual, distance = ((past - middle) / spread).max(axis=1), (np.log1p(current) - middle) / spread
    score, limit = float(distance.max()), max(3.5, float(np.quantile(usual, 0.99)))
    if score <= limit:
        return []
    top = int(distance.argmax())
    name, value, typical = FEATURES[top], current[top], float(np.expm1(middle[top]))
    return [_put(db, workspace_id, asset_id, "M-HOST-01", now.isoformat(), kind="anomaly", incident_type=None, score=score, threshold=limit,
                 event_ids=[e.id for e in fresh], title="An unusual hour for this computer",
                 explanation={"why": f"{value:.0f} {name} this hour; {typical:.0f} is typical here, from {len(history)} earlier active hours.",
                              "note": "Learned only from this computer. An anomaly score is not a probability of compromise."})]


# ---- what an incident on a real system means ------------------------------------------------------

def scope_for(db: Session, incident: Incident, events: list[Event]) -> list[dict[str, Any]]:
    if incident.incident_type != "host_file_change":
        return []  # blocking an address or an account on a real computer stays a person's job
    ids = {e.fields["resource"] for e in events if e.event_type == "integrity" and e.outcome == "mismatch"}
    files = db.scalars(select(HostFile).where(HostFile.id.in_(ids), HostFile.baseline_id.is_not(None)).order_by(HostFile.path))
    return [scope_entry("HOST_RESTORE_FILE", f.id, {"baseline_id": f.baseline_id}) for f in files
            if f.live_hash != f.approved_hash and (b := db.get(Baseline, f.baseline_id)) and b.details.get("restorable")]


def assess(db: Session, incident: Incident, events: list[Event]) -> tuple[str, str, str]:
    kind = incident.incident_type
    asset = db.get(Asset, incident.asset_ids[0]) if incident.asset_ids else None
    name = asset.name if asset else "the system"
    fails = [e for e in events if e.event_type == "auth" and e.outcome == "failure"]
    sources = sorted({e.fields["source_ip"] for e in fails})
    if kind == "host_account_compromise":
        return "critical", "Someone got in after repeated wrong passwords.", f"An account on {name} was opened from {', '.join(sources[:3])}. Treat it as compromised until its owner confirms."
    if kind == "login_attack":
        return "medium", "The attempts were refused, but they are repeated and automated-looking.", f"{plural(len(sources), 'address is', 'addresses are')} guessing passwords on {name}. None of these sign-ins worked."
    if kind == "host_file_change":
        last = {e.fields["resource"]: e for e in events if e.event_type == "integrity" and e.outcome == "mismatch"}
        gone = sum(e.action == "deleted" for e in last.values())
        many = len(last) >= 10
        return ("critical" if many else "high", "Many approved files changed close together, as ransomware would do." if many else "A file a person approved is no longer the same.",
                f"{plural(len(last), 'approved file')} on {name} changed{f', {gone} of them deleted' if gone else ''}.")
    if kind == "host_inventory_change":
        items = {e.fields["resource"]: e for e in events if e.event_type == "inventory" and e.outcome == "mismatch"}
        only_ports = all(e.fields["kind"] == "port" for e in items.values())
        return ("medium" if only_ports else "high", "A new port can be an ordinary program that was just installed." if only_ports else "New accounts and startup items are how intruders keep their access.",
                f"New on {name}: {', '.join(e.fields['label'] for e in list(items.values())[:4])}{' and more' if len(items) > 4 else ''}.")
    if kind == "rule_match":
        rows = db.scalars(select(Detection).join(IncidentEvidence, IncidentEvidence.ref_id == Detection.id)
                          .where(IncidentEvidence.incident_id == incident.id, Detection.incident_type == "rule_match")).all()
        level = max((d.explanation.get("severity", "medium") for d in rows), key=LEVELS.index, default="medium")
        return level, "Set by the person who wrote the rule or the watchlist entry.", " ".join(dict.fromkeys(d.explanation["why"] for d in rows))[:500]
    fields = sorted({c["field"] for e in events for c in e.fields.get("changes", [])})
    return "high", "Settings that protect the code are different from the approved ones.", f"Changed on {name}: {', '.join(fields)}."
