from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import case, false, func, or_, select

from ..ai.assist import similar
from ..audit.service import activity, record
from ..auth.service import limiter
from ..detection.attack import technique, techniques_for
from ..detection.service import incident_detections, incident_events
from ..incidents.orchestrator import begin_investigation, make_plan
from ..incidents.state import ACTIVE, transition
from ..investigation.service import answer
from ..jobs.queue import enqueue
from ..models import (
    ActivityEvent,
    Asset,
    AuditEvent,
    Feedback,
    Finding,
    HostFile,
    Identity,
    Incident,
    IncidentEvidence,
    IncidentTransition,
    Job,
    LabRun,
    Membership,
    Relationship,
    ResponsePlan,
    User,
    VerificationCheck,
)
from ..plans.catalog import CATALOG
from ..plans.service import create_plan
from ..policies.gateway import ActionProposal
from ..util import DomainError, new_id, utcnow
from .deps import Db, Investigator, Page, Reader, Responder, Size, own_incident
from .serialize import asset_names, incident_row, paged, plan_full, row

router = APIRouter()
SEVERITY = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Incident.severity, else_=0)
STAGES = {"investigated": "PLAN_READY", "acted": "EXECUTING"}


@router.get("/incidents")
def list_incidents(who: Reader, db: Db, q: str = "", status: str = "", severity: str = "", asset: str = "", stage: str = "",
                   owner: str = "", benchmark: bool = False, sort: Literal["created", "severity", "status", "number"] = "created",
                   order: Literal["asc", "desc"] = "desc", page: Page = 1, size: Size = 20) -> dict[str, Any]:
    names = asset_names(db, who.workspace_id)
    stmt = select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(benchmark))
    if q:
        hits = [i for i, n in names.items() if q.lower() in n.lower()]
        digits = q.upper().removeprefix("INC-").lstrip("0")
        stmt = stmt.where(or_(Incident.title.icontains(q, autoescape=True), Incident.id == q,
                              Incident.number == int(digits) if digits.isdigit() and len(digits) < 9 else false(),
                              *[Incident.asset_ids.contains([a]) for a in hits]))
    if status == "active":
        stmt = stmt.where(Incident.status.in_(ACTIVE))
    elif status:
        stmt = stmt.where(Incident.status.in_(status.split(",")))
    if severity:
        stmt = stmt.where(Incident.severity.in_(severity.split(",")))
    if asset:
        stmt = stmt.where(Incident.asset_ids.contains([asset]))
    if owner:
        stmt = stmt.where(Incident.assignee_id == (who.user_id if owner == "me" else owner) if owner != "none" else Incident.assignee_id.is_(None))
    if stage in STAGES:
        stmt = stmt.where(Incident.id.in_(select(IncidentTransition.incident_id).where(IncidentTransition.to_status == STAGES[stage])))
    elif stage == "contained":
        stmt = stmt.where(Incident.contained_at.is_not(None))
    elif stage == "verified":
        stmt = stmt.where(Incident.status == "RESOLVED")
    column: Any = {"created": Incident.created_at, "severity": SEVERITY, "status": Incident.status, "number": Incident.number}[sort]
    stmt = stmt.order_by(column.desc() if order == "desc" else column.asc(), Incident.number.desc())
    items, total = paged(db, stmt, page, size)
    counts = dict(db.execute(select(IncidentEvidence.incident_id, func.count()).where(
        IncidentEvidence.incident_id.in_([i.id for i in items]), IncidentEvidence.ref_type == "event")
        .group_by(IncidentEvidence.incident_id)).tuples().all())
    return {"items": [incident_row(i, names, counts.get(i.id, 0)) for i in items], "total": total, "page": page, "size": size}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, who: Reader, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id)
    names = asset_names(db, who.workspace_id)
    plans = db.scalars(select(ResponsePlan).where(ResponsePlan.incident_id == incident.id).order_by(ResponsePlan.created_at.desc()))
    findings = [row(f) for f in db.scalars(select(Finding).where(Finding.incident_id == incident.id).order_by(Finding.created_at.desc()))]
    people = db.scalars(select(Identity).where(Identity.id.in_(incident.identity_ids)))
    run = db.get(LabRun, incident.lab_run_id) if incident.lab_run_id else None
    events = incident_events(db, incident.id)
    return {
        **incident_row(incident, names, len(events)), "identities": [row(p) for p in people], "run": row(run, "config") if run else None,
        "transitions": [row(t) for t in db.scalars(select(IncidentTransition).where(IncidentTransition.incident_id == incident.id).order_by(IncidentTransition.id))],
        "finding": next((f for f in findings if f["status"] == "current"), None), "finding_history": len(findings),
        "plans": [plan_full(db, p) for p in plans],
        "checks": [row(c) for c in db.scalars(select(VerificationCheck).where(VerificationCheck.incident_id == incident.id).order_by(VerificationCheck.created_at, VerificationCheck.name))],
        "explaining": db.scalar(select(Job.id).where(Job.kind == "explain", Job.payload["incident_id"].astext == incident.id, Job.status.in_(["queued", "running"])).limit(1)) is not None,
        "playbook": [{**s, "title": CATALOG[s["action_type"]].title} for s in incident.task_scope],
    }


@router.get("/incidents/{incident_id}/evidence")
def evidence(incident_id: str, who: Reader, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id)
    detections = incident_detections(db, incident.id)
    return {"events": [row(e) for e in incident_events(db, incident.id)],
            "detections": [{**row(d), "techniques": [technique(t) for t in techniques_for(d.detector, d.explanation)]} for d in detections],
            "activity": [row(a) for a in db.scalars(select(ActivityEvent).where(ActivityEvent.incident_id == incident.id).order_by(ActivityEvent.id))],
            "systems": [{"id": a.id, "name": a.name, "type": a.asset_type} for a in db.scalars(select(Asset).where(Asset.id.in_(incident.asset_ids)).order_by(Asset.name))]}


@router.get("/incidents/{incident_id}/audit")
def incident_audit(incident_id: str, who: Reader, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id)
    match = [AuditEvent.entity_id == incident.id, AuditEvent.details["incident"].astext == incident.id]
    if incident.lab_run_id:
        match.append(AuditEvent.correlation_id == incident.lab_run_id)
    rows = db.scalars(select(AuditEvent).where(AuditEvent.workspace_id == who.workspace_id, or_(*match)).order_by(AuditEvent.id))
    return {"items": [row(a) for a in rows]}


@router.get("/relationships")
def relationships(who: Reader, db: Db, incident_id: str = "", relation: str = "") -> dict[str, Any]:
    stmt = select(Relationship).where(Relationship.workspace_id == who.workspace_id).order_by(Relationship.id)
    if incident_id:
        own_incident(db, who, incident_id)
        stmt = stmt.where(Relationship.incident_id == incident_id)
    else:
        recent = select(Incident.id).where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False)).order_by(Incident.created_at.desc()).limit(4)
        stmt = stmt.where(Relationship.incident_id.in_(recent))
    if relation:
        stmt = stmt.where(Relationship.relation == relation)
    edges = list(db.scalars(stmt.limit(300)))
    labels = {f"asset:{k}": v for k, v in asset_names(db, who.workspace_id).items()}
    labels |= {f"identity:{i}": n for i, n in db.execute(select(Identity.id, Identity.name).where(Identity.workspace_id == who.workspace_id))}
    labels |= {f"resource:{i}": re.split(r"[\\/]", p)[-1] for i, p in db.execute(select(HostFile.id, HostFile.path).where(HostFile.workspace_id == who.workspace_id))}
    labels |= {f"incident:{i}": f"INC-{n:04d}" for i, n in db.execute(select(Incident.id, Incident.number).where(Incident.workspace_id == who.workspace_id))}
    degree: dict[str, int] = {}
    for e in edges:
        for ref in (e.source_ref, e.target_ref):
            degree[ref] = degree.get(ref, 0) + 1
    nodes = [{"id": r, "kind": r.split(":")[0], "label": labels.get(r, r.split(":", 1)[1]), "degree": d} for r, d in sorted(degree.items())]
    return {"nodes": nodes, "edges": [row(e) for e in edges]}


class Reason(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/incidents/{incident_id}/investigate", status_code=202)
def start_investigation(incident_id: str, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    begin_investigation(db, incident, who.actor)
    job = enqueue(db, who.workspace_id, "investigate", {"incident_id": incident.id, "actor": who.email, "role": who.role},
                  f"investigate:{incident.id}:{new_id('n')}")
    db.commit()
    return {"job_id": job.id, "status": incident.status}


class PlanBody(BaseModel):
    source: Literal["runbook", "ai", "analyst"] = "runbook"
    proposals: list[ActionProposal] = Field(default_factory=list, max_length=6)


@router.post("/incidents/{incident_id}/plans", status_code=201)
def new_plan(incident_id: str, body: PlanBody, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    if not incident.task_scope:
        raise DomainError(409, "nothing_to_do", "This incident's evidence does not call for any automatic change.")
    if incident.status not in ("INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL"):
        raise DomainError(409, "not_plannable", f"A plan cannot be made while the incident is {incident.status}.")
    if body.source == "analyst":
        if not body.proposals:
            raise DomainError(422, "empty_plan", "Choose at least one action.")
        if incident.status != "INVESTIGATING":
            transition(db, incident, "INVESTIGATING", who.actor, "Planning again")
        plan = create_plan(db, incident, who.actor, body.proposals, "analyst", who.email)
        db.commit()
    else:
        made = make_plan(db, incident, who.actor, force_runbook=body.source == "runbook")
        if made is None:
            raise DomainError(409, "changed_meanwhile", "The incident changed while the model was thinking. Look at it again, then plan.")
        plan = made
    return plan_full(db, plan)


class Dismissal(Reason):
    verdict: Literal["", "false_alarm", "expected"] = ""


@router.post("/incidents/{incident_id}/dismiss")
def dismiss(incident_id: str, body: Dismissal, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    transition(db, incident, "DISMISSED", who.actor, body.reason)
    incident.verdict = body.verdict
    db.commit()
    return {"status": incident.status}


@router.post("/incidents/{incident_id}/confirm", status_code=202)
def confirm(incident_id: str, body: Reason, who: Responder, db: Db) -> dict[str, Any]:
    """A person did the runbook steps by hand. Their word is recorded; the checks decide."""
    from ..hosts.confirm import MANUAL
    incident = own_incident(db, who, incident_id, lock=True)
    if incident.incident_type not in MANUAL or incident.status != "INVESTIGATING":
        raise DomainError(409, "not_confirmable", "This incident is not waiting for steps done by hand.")
    record(db, who.actor, "incident.steps_done", "incident", incident.id, reason=body.reason)
    job = enqueue(db, who.workspace_id, "confirm", {"incident_id": incident.id, "actor": who.email, "role": who.role, "reason": body.reason}, f"confirm:{incident.id}:{new_id('n')}")
    db.commit()
    return {"job_id": job.id}


@router.post("/incidents/{incident_id}/accept")
def accept(incident_id: str, body: Reason, who: Responder, db: Db) -> dict[str, Any]:
    """The change was legitimate: approve what is there now and close the incident."""
    from ..hosts.confirm import accept_change
    incident = own_incident(db, who, incident_id, lock=True)
    accept_change(db, who.actor, incident, body.reason)
    db.commit()
    return {"status": incident.status}


@router.post("/incidents/{incident_id}/reopen")
def reopen(incident_id: str, body: Reason, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    transition(db, incident, "REOPENED", who.actor, body.reason)
    incident.verdict = ""
    db.commit()
    return {"status": incident.status}


class Owner(BaseModel):
    user_id: str | None = Field(default=None, max_length=64)


@router.post("/incidents/{incident_id}/assign")
def assign(incident_id: str, body: Owner, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    name = "nobody"
    if body.user_id:
        found = db.scalar(select(User).join(Membership, Membership.user_id == User.id).where(
            User.id == body.user_id, User.enabled.is_(True), Membership.workspace_id == who.workspace_id))
        if found is None:
            raise DomainError(404, "not_found", "That person is not in this team.")
        name = found.name
    if incident.assignee_id != body.user_id:
        incident.assignee_id, incident.updated_at = body.user_id, utcnow()
        record(db, who.actor, "incident.assigned", "incident", incident.id, details={"to": body.user_id, "name": name})
        activity(db, who.workspace_id, "incident.assigned", f"INC-{incident.number:04d} now belongs to {name}", incident.id, incident.lab_run_id)
    db.commit()
    return {"assignee_id": incident.assignee_id}


@router.get("/incidents/{incident_id}/similar")
def look_alikes(incident_id: str, who: Reader, db: Db) -> dict[str, Any]:
    return {"items": similar(db, own_incident(db, who, incident_id)), "method": "TF-IDF over detector, technique, system and account, compared by cosine similarity. It runs on this machine."}


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: str, body: Note, who: Investigator, db: Db) -> dict[str, Any]:
    incident = own_incident(db, who, incident_id, lock=True)
    incident.notes = [*incident.notes, {"at": utcnow().isoformat(), "by": who.email, "text": body.text}]
    record(db, who.actor, "incident.note", "incident", incident.id)
    db.commit()
    return {"notes": incident.notes}


class FeedbackBody(BaseModel):
    label: Literal["accurate", "partly_accurate", "wrong"]
    comment: str = Field(default="", max_length=2000)


@router.post("/findings/{finding_id}/feedback", status_code=201)
def feedback(finding_id: str, body: FeedbackBody, who: Investigator, db: Db) -> dict[str, Any]:
    """Stored for offline review. Nothing retrains or changes behavior because of it."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise DomainError(404, "not_found", "That finding does not exist.")
    incident = own_incident(db, who, finding.incident_id)
    db.add(Feedback(id=new_id("fbk"), incident_id=incident.id, finding_id=finding.id, actor=who.email, label=body.label,
                    comment=body.comment, created_at=utcnow()))
    if body.label == "wrong":
        finding.status = "rejected"
    record(db, who.actor, "finding.feedback", "finding", finding.id, details={"label": body.label, "incident": incident.id})
    db.commit()
    return {"ok": True}


class Question(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    incident_id: str | None = Field(default=None, max_length=64)


@router.post("/analyst/query")
def ask(body: Question, who: Reader, db: Db) -> dict[str, Any]:
    limiter.check(f"analyst:{who.user_id}", 20, 60)
    incident = own_incident(db, who, body.incident_id) if body.incident_id else None
    result = answer(db, who.workspace_id, body.question, incident)
    record(db, who.actor, "analyst.query", "incident" if incident else "workspace", incident.id if incident else who.workspace_id,
           details={"provider": result["provider"], "fallback": result["fallback"]})
    db.commit()
    return {**result, "at": utcnow().isoformat()}
