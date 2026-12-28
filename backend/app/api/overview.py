from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter
from sqlalchemy import func, or_, select

from ..ai.briefing import write
from ..auth.service import limiter
from ..detection import anomaly
from ..detection.features import split_windows, window_features
from ..incidents.state import ACTIVE
from ..models import (
    ActivityEvent,
    Asset,
    Detection,
    Event,
    Execution,
    Identity,
    Incident,
    IncidentEvidence,
    IncidentTransition,
    LabRun,
    PolicyDecision,
    ResponseAction,
    ResponsePlan,
)
from ..util import plural, utcnow
from .deps import Db, Reader
from .serialize import asset_names, incident_row, row

router = APIRouter()
RANGES = {"24h": (timedelta(hours=24), timedelta(hours=1)), "7d": (timedelta(days=7), timedelta(hours=6)),
          "30d": (timedelta(days=30), timedelta(days=1))}


@router.get("/overview")
def overview(who: Reader, db: Db, range: Literal["24h", "7d", "30d"] = "24h") -> dict[str, Any]:
    span, step = RANGES[range]
    now = utcnow()
    start = now - span
    real = [Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False)]
    incidents = list(db.scalars(select(Incident).where(*real, Incident.created_at >= start)))
    active = list(db.scalars(select(Incident).where(*real, Incident.status.in_(ACTIVE))))
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == who.workspace_id)))

    buckets = int(span / step)
    series = [{"t": (start + step * i).isoformat(), "events": 0, "signals": 0, "incidents": 0} for i in _range(buckets)]

    def slot(at: datetime) -> int:
        return min(buckets - 1, max(0, int((at - start) / step)))

    for at, outcome in db.execute(select(Event.timestamp, Event.outcome).where(
            Event.workspace_id == who.workspace_id, Event.timestamp >= start, Event.timestamp <= now)):
        series[slot(at)]["events"] += 1  # type: ignore[operator]
        if outcome in ("failure", "denied", "mismatch"):
            series[slot(at)]["signals"] += 1  # type: ignore[operator]
    for i in incidents:
        series[slot(i.created_at)]["incidents"] += 1  # type: ignore[operator]

    resolved = [i for i in incidents if i.status == "RESOLVED"]

    ids = [i.id for i in incidents]
    reached: dict[str, set[str]] = {}
    for incident_id, to in db.execute(select(IncidentTransition.incident_id, IncidentTransition.to_status).where(
            IncidentTransition.incident_id.in_(ids))):
        reached.setdefault(to, set()).add(incident_id)
    executed = set(db.scalars(select(ResponsePlan.incident_id).join(ResponseAction, ResponseAction.plan_id == ResponsePlan.id)
                              .join(Execution, Execution.action_id == ResponseAction.id)
                              .where(ResponsePlan.incident_id.in_(ids), Execution.status == "EXECUTED")))
    contained = [(i.contained_at - i.created_at).total_seconds() for i in incidents if i.contained_at and i.id in executed]
    # Anything that was acted on counts, so a failed fix that is later dismissed still lowers the rate.
    working = {i.id for i in active}
    finished = [i for i in incidents if i.id not in working and (i.id in executed or i.status == "RESOLVED")]
    lifecycle = [
        {"stage": "detected", "label": "Detected", "count": len(ids)},
        {"stage": "investigated", "label": "Investigated", "count": len(reached.get("PLAN_READY", set()))},
        {"stage": "acted", "label": "Acted on", "count": len(executed)},
        {"stage": "contained", "label": "Contained", "count": len([i for i in incidents if i.contained_at])},
        {"stage": "verified", "label": "Recovery verified", "count": len(resolved)},
    ]

    names = asset_names(db, who.workspace_id)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    queue = sorted(active, key=lambda i: (order.get(i.severity, 9), i.created_at))[:6]
    counts = dict(db.execute(select(IncidentEvidence.incident_id, func.count()).where(
        IncidentEvidence.incident_id.in_([i.id for i in queue]), IncidentEvidence.ref_type == "event")
        .group_by(IncidentEvidence.incident_id)).tuples().all())
    denied = db.scalar(select(func.count()).select_from(PolicyDecision).join(Incident, Incident.id == PolicyDecision.incident_id)
                       .where(*real, PolicyDecision.effect == "deny", PolicyDecision.created_at >= start))
    feed = db.scalars(select(ActivityEvent).where(ActivityEvent.workspace_id == who.workspace_id)
                      .order_by(ActivityEvent.id.desc()).limit(12))
    return {
        "generated_at": now.isoformat(), "range": range,
        "mystery": db.scalar(select(LabRun.id).where(LabRun.workspace_id == who.workspace_id, LabRun.status == "solving").limit(1)),
        "kpis": {
            "assets": len(assets), "assets_unhealthy": sum(a.health in ("degraded", "unhealthy") for a in assets),
            "assets_unknown": sum(a.health == "unknown" for a in assets),
            "active": len(active), "active_high": sum(i.severity in ("high", "critical") for i in active),
            "mttc_seconds": round(sum(contained) / len(contained), 1) if contained else None, "mttc_n": len(contained),
            "recovery_rate": round(len(resolved) / len(finished), 4) if finished else None, "recovery_n": len(finished),
            "denied_actions": denied},
        "series": series, "severity": Counter(i.severity for i in active), "lifecycle": lifecycle,
        "priority": [incident_row(i, names, counts.get(i.id, 0)) for i in queue],
        "activity": [row(a) for a in feed], "briefing": _briefing(active, resolved, denied or 0, assets),
    }


_range = range
ORDINARY, NOTABLE = 140, 220  # enough to see the rhythm of a day without drawing every event
TOLD = ("resource", "path", "device", "granted_to", "change_ticket", "account", "source_ip", "destination", "bytes", "readable", "role", "kind", "name")  # what one line of text needs


@router.get("/scene")
def scene(who: Reader, db: Db, range: Literal["24h", "7d", "30d"] = "24h") -> dict[str, Any]:
    """What the moving picture on the overview plays: recorded events, and from when until when each incident was open."""
    now, span = utcnow(), RANGES[range][0]
    start = now - span
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == who.workspace_id).order_by(Asset.name)))
    incidents = list(db.scalars(select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False), Incident.status != "NEW",
                                                       (Incident.created_at >= start) | Incident.status.in_(ACTIVE)).order_by(Incident.created_at)))
    where: dict[str, set[str]] = {}  # the system each incident is about, not every system its evidence mentions
    for incident_id, kind, asset_id in db.execute(select(IncidentEvidence.incident_id, Detection.incident_type, Detection.asset_id).join(Detection, Detection.id == IncidentEvidence.ref_id)
                                                  .where(IncidentEvidence.ref_type == "detection", IncidentEvidence.incident_id.in_([i.id for i in incidents]))):
        if any(i.id == incident_id and i.incident_type == kind for i in incidents):
            where.setdefault(incident_id, set()).add(asset_id)
    evidence = {e for ids in db.scalars(select(Detection.event_ids).where(Detection.workspace_id == who.workspace_id, Detection.created_at >= start)) for e in ids}
    columns = select(Event.id, Event.timestamp, Event.asset_id, Event.identity_id, Event.event_type, Event.action, Event.outcome, Event.fields).where(
        Event.workspace_id == who.workspace_id, Event.timestamp >= start, Event.timestamp <= now)
    odd = or_(Event.outcome.in_(["failure", "denied", "mismatch"]), Event.id.in_(evidence))
    total = db.scalar(select(func.count()).select_from(columns.subquery())) or 0
    notable = list(db.execute(columns.where(odd).order_by(Event.timestamp.desc()).limit(NOTABLE)))
    ordinary = list(db.execute(columns.where(~odd).order_by(Event.timestamp)))
    step = max(1, len(ordinary) / ORDINARY)
    ordinary = [ordinary[int(i * step)] for i in _range(int(len(ordinary) / step))]
    people = {i.id: i.name for i in db.scalars(select(Identity).where(Identity.workspace_id == who.workspace_id))}
    shown = sorted([*notable, *ordinary], key=lambda e: e.timestamp)
    return {
        "from": start.isoformat(), "to": now.isoformat(), "total": total,
        "systems": [{"id": a.id, "name": a.name, "type": a.asset_type, "health": a.health, "last_seen": a.last_seen, "criticality": a.criticality} for a in assets],
        "events": [{"id": e.id, "at": e.timestamp.isoformat(), "asset": e.asset_id, "identity": e.identity_id, "who": people.get(e.identity_id or "", ""), "fields": {k: e.fields[k] for k in TOLD if e.fields.get(k) is not None}, "type": e.event_type, "action": e.action,
                    "outcome": e.outcome, "hostile": e.id in evidence} for e in shown],
        "incidents": [{"id": i.id, "ref": f"INC-{i.number:04d}", "title": i.title, "severity": i.severity, "status": i.status, "assets": sorted(where.get(i.id, set())) or i.asset_ids, "from": i.created_at.isoformat(),
                       "to": None if i.status in ACTIVE else (i.resolved_at or i.updated_at).isoformat(), "resolved": i.status == "RESOLVED"} for i in incidents]}


@router.post("/briefing")
def briefing(who: Reader, db: Db) -> dict[str, Any]:
    limiter.check(f"assist:{who.user_id}", 20, 60)
    return write(db, who.workspace_id, who.is_lab, 24)


def _briefing(active: list[Incident], resolved: list[Incident], denied: int, assets: list[Asset]) -> dict[str, Any]:
    lines: list[dict[str, Any]] = []
    for i in active[:3]:
        lines.append({"text": f"INC-{i.number:04d} ({i.severity}) is {i.status.lower().replace('_', ' ')}: {i.title}.", "incident_id": i.id})
    for a in assets:
        if a.health in ("degraded", "unhealthy"):
            lines.append({"text": f"{a.name} is {a.health} compared with its approved state.", "asset_id": a.id})
    quiet = [a.name for a in assets if a.health == "unknown"]
    if quiet:
        lines.append({"text": f"Nothing can be said about {', '.join(quiet[:3])}{' and others' if len(quiet) > 3 else ''}: not reporting, or not approved yet."})
    if resolved:
        lines.append({"text": f"{plural(len(resolved), 'incident')} in this period ended with verified recovery."})
    if denied:
        lines.append({"text": f"The policy gateway denied {plural(denied, 'proposed action')}."})
    return {"lines": lines, "source": "Computed from stored records, not written by a language model."}


@router.get("/drift")
def drift(who: Reader, db: Db) -> dict[str, Any]:
    if not who.is_lab:
        return {"status": "unavailable", "reason": "This model is only used in the lab. Real computers learn their own baseline."}
    events = list(db.scalars(select(Event).where(
        Event.workspace_id == who.workspace_id, Event.identity_id.is_not(None), Event.lab_run_id.is_(None),
        Event.event_type.in_(["auth", "file_access"]), Event.timestamp > utcnow() - timedelta(days=7)).order_by(Event.timestamp)))
    rows, by_identity = [], {}  # type: ignore[var-annotated]
    for e in events:
        by_identity.setdefault(e.identity_id, []).append(e)
    for own in by_identity.values():
        prior = None
        for window in split_windows(own):
            rows.append(window_features(window, prior))
            prior = window[-1].timestamp
    return anomaly.drift(rows)
