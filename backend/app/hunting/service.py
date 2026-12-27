"""Searching stored events, and running a team's own rules and watchlist over new ones."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Asset, Detection, DetectionRule, Event, Identity, Indicator
from ..util import new_id, plural, utcnow
from .query import compile_query

SCAN_LIMIT = 20_000
MAX_EVIDENCE = 40
FACETS: dict[str, Any] = {
    "type": Event.event_type, "outcome": Event.outcome, "asset": Event.asset_id, "account": func.coalesce(Event.fields["account"].astext, Event.identity_id),
    "ip": Event.fields["source_ip"].astext, "action": Event.action}


def search(db: Session, workspace_id: str, text: str, hours: int, page: int, size: int) -> dict[str, Any]:
    now = utcnow()
    where = compile_query(db, workspace_id, text) & (Event.timestamp > now - timedelta(hours=hours)) & (Event.timestamp <= now + timedelta(minutes=5))
    total = db.scalar(select(func.count()).select_from(Event).where(where)) or 0
    items = list(db.scalars(select(Event).where(where).order_by(Event.timestamp.desc(), Event.id).offset((page - 1) * size).limit(size)))
    names = {i: n for i, n in db.execute(select(Asset.id, Asset.name).where(Asset.workspace_id == workspace_id))}
    people = {i: n for i, n in db.execute(select(Identity.id, Identity.name).where(Identity.workspace_id == workspace_id))}
    facets = {}
    for key, column in FACETS.items():
        rows = db.execute(select(column, func.count()).where(where, column.is_not(None)).group_by(column).order_by(func.count().desc()).limit(6))
        facets[key] = [{"value": v, "label": names.get(v) or people.get(v) or v, "count": n} for v, n in rows]
    buckets = 48
    step = hours * 3600 / buckets
    start = now - timedelta(hours=hours)
    slot = func.least(buckets - 1, func.greatest(0, func.floor((func.extract("epoch", Event.timestamp) - start.timestamp()) / step)))
    bad = Event.outcome.in_(["failure", "denied", "mismatch"])
    counted = {int(s): (n, b) for s, n, b in db.execute(select(slot, func.count(), func.count().filter(bad)).where(where).group_by(slot))}
    return {"items": items, "total": total, "facets": facets, "names": {**names, **people}, "histogram": [
        {"t": (start + timedelta(seconds=step * i)).isoformat(), "events": counted.get(i, (0, 0))[0], "signals": counted.get(i, (0, 0))[1]} for i in range(buckets)]}


# ---- rules ---------------------------------------------------------------------------------------

def group_of(e: Event, group_by: str) -> str:
    return {"ip": str(e.fields.get("source_ip") or ""), "account": str(e.identity_id or e.fields.get("account") or ""),
            "asset": e.asset_id, "none": "all"}[group_by]


def fires(events: list[Event], threshold: int, window: timedelta) -> list[list[Event]]:
    """Every separate burst that reaches the limit. One long burst counts once until it stops for a window."""
    out: list[list[Event]] = []
    recent: deque[Event] = deque()
    last: datetime | None = None
    for e in events:
        while recent and recent[0].timestamp <= e.timestamp - window:
            recent.popleft()
        recent.append(e)
        if len(recent) >= threshold:
            if last is not None and e.timestamp - last < window:
                out[-1].append(e)
            else:
                out.append(list(recent))
            last = e.timestamp
    return out


def _grouped(events: list[Event], group_by: str) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if key := group_of(e, group_by):
            groups[key].append(e)
    return groups


def backtest(db: Session, workspace_id: str, query: str, group_by: str, threshold: int, window_minutes: int, days: int) -> dict[str, Any]:
    """What the rule would have done with the events already stored. Reads only."""
    where = compile_query(db, workspace_id, query) & (Event.timestamp > utcnow() - timedelta(days=days))
    events = list(db.scalars(select(Event).where(where).order_by(Event.timestamp.desc()).limit(SCAN_LIMIT)))[::-1]
    names = {i: n for i, n in db.execute(select(Identity.id, Identity.name).where(Identity.workspace_id == workspace_id))}
    names |= {i: n for i, n in db.execute(select(Asset.id, Asset.name).where(Asset.workspace_id == workspace_id))}
    alerts = [{"at": burst[-1].timestamp.isoformat(), "group": names.get(key, key), "events": len(burst)}
              for key, own in _grouped(events, group_by).items() for burst in fires(own, threshold, timedelta(minutes=window_minutes))]
    alerts.sort(key=lambda a: str(a["at"]), reverse=True)
    per_day = Counter(str(a["at"])[:10] for a in alerts)
    return {"events": len(events), "alerts": len(alerts), "days": days, "capped": len(events) == SCAN_LIMIT, "sample": alerts[:12],
            "busiest_day": max(per_day.values(), default=0)}


def _put(db: Session, workspace_id: str, event: Event, detector: str, subject: str, **kw: Any) -> Detection:
    """One open burst is one detection, updated as it grows."""
    old = db.scalar(select(Detection).where(
        Detection.workspace_id == workspace_id, Detection.detector == detector, Detection.explanation["subject"].astext == subject,
        Detection.created_at > utcnow() - timedelta(minutes=10)).order_by(Detection.created_at.desc()).limit(1))
    ids = list(dict.fromkeys([*(old.event_ids if old else []), *kw.pop("event_ids")]))
    ids = ids if len(ids) <= MAX_EVIDENCE else ids[:10] + ids[-(MAX_EVIDENCE - 10):]
    explanation = {**kw.pop("explanation"), "subject": subject}
    if old:
        old.explanation, old.event_ids = explanation, ids
        return old
    row = Detection(id=new_id("det"), created_at=utcnow(), workspace_id=workspace_id, asset_id=event.asset_id, identity_id=event.identity_id,
                    lab_run_id=event.lab_run_id, detector=detector, kind="rule", event_ids=ids, explanation=explanation, **kw)
    db.add(row)
    db.flush()
    return row


def detect(db: Session, workspace_id: str, events: list[Event], lab: bool) -> list[Detection]:
    """In the lab these only add evidence to the run's own incident; on real systems they may open one."""
    if not events:
        return []
    found: list[Detection] = []
    fresh = [e.id for e in events]
    for rule in db.scalars(select(DetectionRule).where(DetectionRule.workspace_id == workspace_id, DetectionRule.enabled.is_(True)).order_by(DetectionRule.number)):
        condition, window = compile_query(db, workspace_id, rule.query), timedelta(minutes=rule.window_minutes)
        for key, own in _grouped(list(db.scalars(select(Event).where(condition, Event.id.in_(fresh)).order_by(Event.timestamp))), rule.group_by).items():
            near = list(db.scalars(select(Event).where(condition, Event.timestamp > own[0].timestamp - window, Event.timestamp <= own[-1].timestamp)
                                   .order_by(Event.timestamp.desc(), Event.id).limit(SCAN_LIMIT)))[::-1]
            for run in {e.lab_run_id for e in own}:  # a lab run is judged on its own events
                bursts = fires([e for e in near if group_of(e, rule.group_by) == key and e.lab_run_id == run], rule.threshold, window)
                if bursts:
                    hits = bursts[-1]
                    found.append(_put(db, workspace_id, hits[-1], f"U-{rule.number:03d}", f"{key}|{run or ''}", detector_version=f"v{rule.version}", title=rule.name,
                                      incident_type="rule_match" if rule.opens_incident and not lab else None, event_ids=[e.id for e in hits],
                                      explanation={"why": f"{plural(len(hits), 'matching event')} within {rule.window_minutes} minutes. The limit is {rule.threshold}.",
                                                   "query": rule.query, "severity": rule.severity, "technique": rule.technique, "rule_id": rule.id}))
    return found + _watchlist(db, workspace_id, events, lab)


def _watchlist(db: Session, workspace_id: str, events: list[Event], lab: bool) -> list[Detection]:
    listed = {(i.kind, i.value.lower()): i for i in db.scalars(select(Indicator).where(Indicator.workspace_id == workspace_id))}
    if not listed:
        return []
    found, hits = [], defaultdict(list)
    for e in events:
        seen = {("ip", e.fields.get("source_ip")), ("account", e.fields.get("account")), ("account", e.identity_id), ("sha256", e.fields.get("observed_hash"))}
        for kind, value in seen:
            if value and (kind, str(value).lower()) in listed:
                hits[(kind, str(value).lower())].append(e)
    for key, own in hits.items():
        item = listed[key]
        found.append(_put(db, workspace_id, own[-1], "W-LIST-01", f"{item.id}|{own[-1].lab_run_id or ''}", detector_version="watchlist-1", title=f"Watchlist match: {item.value[:60]}",
                          incident_type=None if lab else "rule_match", event_ids=[e.id for e in own],
                          explanation={"why": f"{plural(len(own), 'event mentions', 'events mention')} {item.value}, which {item.created_by} put on the watchlist.", "note": item.note,
                                       "severity": "high", "indicator_id": item.id}))
    return found


def watch_query(kind: str, value: str) -> str:
    return {"ip": f'ip:"{value}"', "account": f'account:"{value}"', "sha256": f'"{value}"'}[kind]
