"""The incident state machine. Every status change in the system goes through `transition`."""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record
from ..models import Incident, IncidentTransition
from ..util import DomainError, utcnow

_OPEN_EXITS = {"DISMISSED", "FAILED"}

TRANSITIONS: dict[str, set[str]] = {
    "NEW": {"TRIAGED", "DISMISSED"},
    "TRIAGED": {"INVESTIGATING", "DISMISSED"},
    "INVESTIGATING": {"PLAN_READY", *_OPEN_EXITS},
    "PLAN_READY": {"AWAITING_APPROVAL", "INVESTIGATING", "VERIFYING", "EXECUTING", *_OPEN_EXITS},
    "AWAITING_APPROVAL": {"EXECUTING", "INVESTIGATING", "CONTAINED", *_OPEN_EXITS},
    "EXECUTING": {"VERIFYING", "FAILED"},
    "VERIFYING": {"RESOLVED", "AWAITING_APPROVAL", "CONTAINED", "ROLLBACK_PENDING", "FAILED"},
    "ROLLBACK_PENDING": {"ROLLED_BACK", "FAILED"},
    "ROLLED_BACK": {"REOPENED"},
    "CONTAINED": {"REOPENED"},
    "FAILED": {"REOPENED"},
    "RESOLVED": {"REOPENED"},
    "DISMISSED": {"REOPENED"},
    "REOPENED": {"INVESTIGATING", "DISMISSED"},
}
STATUSES = tuple(TRANSITIONS)
CLOSED = ("RESOLVED", "DISMISSED")
ACTIVE = tuple(s for s in STATUSES if s not in CLOSED)

NEXT_STEP = {
    "NEW": "Triage the incident", "TRIAGED": "Start the investigation",
    "INVESTIGATING": "Choose or generate a response plan", "PLAN_READY": "Review the plan",
    "AWAITING_APPROVAL": "Approve or reject each action", "EXECUTING": "Wait for the change to run",
    "VERIFYING": "Wait for independent checks", "RESOLVED": "Nothing: recovery is verified",
    "DISMISSED": "None: dismissed with a reason", "CONTAINED": "Reopen to finish recovery",
    "FAILED": "Review the failure, then reopen", "ROLLBACK_PENDING": "Review and run the rollback",
    "ROLLED_BACK": "Reopen and plan again", "REOPENED": "Investigate again",
}


def transition(db: Session, incident: Incident, to: str, actor: Actor, reason: str) -> None:
    current = incident.status
    if to not in TRANSITIONS[current]:
        raise DomainError(409, "illegal_transition", f"An incident cannot move from {current} to {to}.")
    now = utcnow()
    incident.status, incident.updated_at, incident.status_reason = to, now, reason
    if to == "RESOLVED":
        incident.resolved_at = now
    if to == "REOPENED":
        incident.resolved_at = None
    db.add(IncidentTransition(incident_id=incident.id, from_status=current, to_status=to,
                              actor=actor.name, reason=reason, at=now))
    record(db, actor, "incident.transition", "incident", incident.id, reason=reason,
           correlation_id=incident.lab_run_id or "", details={"from": current, "to": to})
    activity(db, incident.workspace_id, "incident.status", f"{current} → {to}: {reason}", incident.id,
             incident.lab_run_id, status=to)
