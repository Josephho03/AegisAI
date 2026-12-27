from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter
from sqlalchemy import func, select

from ..ai.briefing import write
from ..auth.service import limiter
from ..detection import anomaly
from ..detection.features import split_windows, window_features
from ..incidents.state import ACTIVE
from ..models import (
    ActivityEvent,
    Asset,
    Event,
    Execution,
    Incident,
    IncidentEvidence,
    IncidentTransition,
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
