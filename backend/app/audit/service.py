"""Append-only audit trail with a hash chain (tamper-evident, not tamper-proof)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..models import ActivityEvent, AuditEvent
from ..util import digest, redact, utcnow

GENESIS = "0" * 64


@dataclass(frozen=True)
class Actor:
    name: str
    role: str
    workspace_id: str


SYSTEM_ROLE = "system"


def system_actor(name: str, workspace_id: str) -> Actor:
    return Actor(name=name, role=SYSTEM_ROLE, workspace_id=workspace_id)


def _body(e: AuditEvent) -> dict[str, Any]:
    return {
        "workspace_id": e.workspace_id, "at": e.at.timestamp(), "actor": e.actor, "role": e.role,
        "action": e.action, "entity_type": e.entity_type, "entity_id": e.entity_id,
        "outcome": e.outcome, "reason": e.reason, "correlation_id": e.correlation_id, "details": e.details,
    }


def record(
    db: Session, actor: Actor, action: str, entity_type: str, entity_id: str, outcome: str = "success",
    reason: str = "", correlation_id: str = "", details: dict[str, Any] | None = None,
) -> AuditEvent:
    # Serialize writers so every row links to exactly one predecessor.
    db.execute(text("SELECT pg_advisory_xact_lock(727001)"))
    prev = db.scalar(
        select(AuditEvent.hash).where(AuditEvent.workspace_id == actor.workspace_id)
        .order_by(AuditEvent.id.desc()).limit(1)
    )
    event = AuditEvent(
        workspace_id=actor.workspace_id, at=utcnow(), actor=actor.name, role=actor.role, action=action,
        entity_type=entity_type, entity_id=entity_id, outcome=outcome, reason=reason[:2000],
        correlation_id=correlation_id, details=redact(details or {}), prev_hash=prev or GENESIS, hash="",
    )
    event.hash = digest([event.prev_hash, _body(event)])
    db.add(event)
    db.flush()
    return event


def verify_chain(db: Session, workspace_id: str) -> dict[str, Any]:
    prev, count = GENESIS, 0
    rows = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == workspace_id).order_by(AuditEvent.id))
    for event in rows:
        if event.prev_hash != prev or event.hash != digest([prev, _body(event)]):
            return {"intact": False, "checked": count, "first_broken_id": event.id}
        prev, count = event.hash, count + 1
    return {"intact": True, "checked": count, "first_broken_id": None}


def activity(
    db: Session, workspace_id: str, kind: str, message: str, incident_id: str | None = None,
    lab_run_id: str | None = None, **data: Any,
) -> None:
    """Persisted progress record; the SSE stream replays these in order."""
    # Same lock as audit: ids become visible in commit order, so a stream cursor never skips one.
    db.execute(text("SELECT pg_advisory_xact_lock(727001)"))
    db.add(ActivityEvent(workspace_id=workspace_id, kind=kind, message=message, incident_id=incident_id,
                         lab_run_id=lab_run_id, data=redact(data), at=utcnow()))
    db.flush()
