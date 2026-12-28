from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ..audit.service import record
from ..auth.service import ROLE_PERMISSIONS
from ..hosts.channel import channel_for
from ..jobs.queue import enqueue
from ..lab_client import LabClient
from ..models import (
    Execution,
    Incident,
    Membership,
    Policy,
    PolicyDecision,
    ResponseAction,
    ResponsePlan,
    Runbook,
    RunbookVersion,
    User,
)
from ..plans.catalog import CATALOG, actions_for, describe
from ..plans.service import any_preview, current_approval, decide, load_action
from ..policies.gateway import ActionProposal, PolicySettings, active_policy, evaluate
from ..recovery.verifier import check_action, save
from ..util import DomainError, new_id, utcnow
from .deps import Admin, Db, Page, Reader, Responder, Size, own_incident
from .serialize import paged, plan_full, plan_row, row

router = APIRouter()
QUEUES = {"awaiting": ["PROPOSED", "APPROVED"], "executing": ["EXECUTING"], "failed": ["FAILED", "VERIFY_FAILED", "BLOCKED"],
          "verified": ["VERIFIED"], "rolled_back": ["ROLLED_BACK"], "denied": ["DENIED", "REJECTED"]}


@router.get("/response/actions")
def actions(who: Reader, db: Db, queue: str = "awaiting", page: Page = 1, size: Size = 25) -> dict[str, Any]:
    base = (select(ResponseAction).join(ResponsePlan, ResponsePlan.id == ResponseAction.plan_id)
            .join(Incident, Incident.id == ResponsePlan.incident_id)
            .where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False)))
    items, total = paged(db, base.where(ResponseAction.status.in_(QUEUES.get(queue, []))).order_by(ResponsePlan.created_at.desc(), ResponseAction.position), page, size)
    counts = {k: paged(db, base.where(ResponseAction.status.in_(v)), 1, 1)[1] for k, v in QUEUES.items()}
    out = []
    for a in items:
        plan = db.get(ResponsePlan, a.plan_id)
        incident = db.get(Incident, plan.incident_id) if plan else None
        full = next(x for x in plan_full(db, plan)["actions"] if x["id"] == a.id) if plan else {}
        out.append({**full, "plan": plan_row(db, plan, who.workspace_id) if plan else None,
                    "incident": {"id": incident.id, "ref": f"INC-{incident.number:04d}", "title": incident.title, "status": incident.status} if incident else None})
    return {"items": out, "total": total, "page": page, "counts": counts}


def _plan(db: Any, who: Any, plan_id: str) -> tuple[Incident, ResponsePlan]:
    plan = db.get(ResponsePlan, plan_id)
    if plan is None:
        raise DomainError(404, "not_found", "That plan does not exist.")
    return own_incident(db, who, plan.incident_id), plan


@router.get("/plans/{plan_id}")
def get_plan(plan_id: str, who: Reader, db: Db) -> dict[str, Any]:
    return plan_full(db, _plan(db, who, plan_id)[1])


@router.post("/plans/{plan_id}/dry-run")
def dry_run(plan_id: str, who: Reader, db: Db) -> dict[str, Any]:
    """Preview again against live state. Read-only: it never changes the reviewed plan."""
    _, plan = _plan(db, who, plan_id)
    state = LabClient().state() if who.is_lab else None
    out = []
    for a in plan_full(db, plan)["actions"]:
        if a["action_hash"]:
            fresh = any_preview(db, who.workspace_id, a["action_type"], a["target"], a["params"], state)
            out.append({"action_id": a["id"], **fresh, "stale": fresh["state_hash"] != a["state_hash"]})
    return {"actions": out}


class DecisionBody(BaseModel):
    action_hash: str = Field(min_length=64, max_length=64)
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/actions/{action_id}/approve")
def approve(action_id: str, body: DecisionBody, who: Responder, db: Db) -> dict[str, Any]:
    incident, action = decide(db, who.actor, action_id, "approve", body.reason, body.action_hash)
    db.commit()
    return {"action_id": action.id, "status": action.status, "incident_status": incident.status}


@router.post("/actions/{action_id}/reject")
def reject(action_id: str, body: DecisionBody, who: Responder, db: Db) -> dict[str, Any]:
    from ..recovery.service import settle
    incident, action = decide(db, who.actor, action_id, "reject", body.reason, body.action_hash)
    plan = db.get(ResponsePlan, action.plan_id)
    if plan:
        settle(db, channel_for(db, who.workspace_id), incident, plan, who.actor)
    db.commit()
    return {"action_id": action.id, "status": action.status, "incident_status": incident.status}


@router.post("/actions/{action_id}/execute", status_code=202)
def execute(action_id: str, who: Responder, db: Db) -> dict[str, Any]:
    """Enqueue only. The worker re-runs every authorization check immediately before mutating."""
    incident, _, action = load_action(db, who.workspace_id, action_id, lock=True)
    approval = current_approval(db, action.id)
    if approval is None or approval.decision != "approve":
        raise DomainError(409, "not_approved", "This action has not been approved.")
    if action.status == "APPROVED" and incident.status != "AWAITING_APPROVAL":
        raise DomainError(409, "busy", f"The incident is {incident.status.lower().replace('_', ' ')}. Wait for the current step to finish.")
    if action.status not in ("APPROVED", "EXECUTING", "VERIFIED"):
        raise DomainError(409, "not_executable", f"This action is {action.status.lower().replace('_', ' ')}.")
    job = enqueue(db, who.workspace_id, "execute_action", {"action_id": action.id, "incident_id": incident.id, "actor": who.email, "role": who.role},
                  f"execute:{approval.id}")
    if job.status == "failed" and action.status == "APPROVED":  # the target was unreachable; nothing ran
        job.status, job.attempts, job.error, job.finished_at = "queued", 0, "", None
    if job.attempts == 0:
        record(db, who.actor, "action.execute_requested", "action", action.id, correlation_id=incident.lab_run_id or "", details={"incident": incident.id, "job": job.id})
    db.commit()
    return {"job_id": job.id, "job_status": job.status}


def _execution(db: Any, who: Any, execution_id: str) -> tuple[Incident, ResponseAction, Execution]:
    execution = db.get(Execution, execution_id)
    if execution is None:
        raise DomainError(404, "not_found", "That execution does not exist.")
    incident, _, action = load_action(db, who.workspace_id, execution.action_id)
    return incident, action, execution


@router.get("/executions/{execution_id}")
def get_execution(execution_id: str, who: Reader, db: Db) -> dict[str, Any]:
    _, action, execution = _execution(db, who, execution_id)
    return {**row(execution), "action_type": action.action_type, "target": action.target}


@router.post("/executions/{execution_id}/verify")
def verify_again(execution_id: str, who: Responder, db: Db) -> dict[str, Any]:
    """Re-check live state on demand. It records evidence but never changes the incident's status."""
    incident, action, execution = _execution(db, who, execution_id)
    if execution.status != "EXECUTED":
        raise DomainError(409, "not_executed", "There is nothing to verify yet.")
    checks = check_action(db, channel_for(db, who.workspace_id), action)
    passed = save(db, incident.id, "recheck", checks, execution.id)
    record(db, who.actor, "action.rechecked", "execution", execution.id, "success" if passed else "failure", details={"incident": incident.id})
    db.commit()
    return {"passed": passed, "checks": [c.__dict__ for c in checks]}


class RollbackBody(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/executions/{execution_id}/rollback", status_code=202)
def request_rollback(execution_id: str, body: RollbackBody, who: Responder, db: Db) -> dict[str, Any]:
    incident, action, execution = _execution(db, who, execution_id)
    if incident.status != "ROLLBACK_PENDING" or action.status != "VERIFY_FAILED" or not execution.snapshot_id:
        raise DomainError(409, "not_eligible", "Rollback is available only after a failed verification.")
    job = enqueue(db, who.workspace_id, "rollback", {"execution_id": execution.id, "incident_id": incident.id, "actor": who.email, "role": who.role, "reason": body.reason},
                  f"rollback:{execution.id}")
    record(db, who.actor, "rollback.approved", "execution", execution.id, reason=body.reason, correlation_id=incident.lab_run_id or "", details={"incident": incident.id})
    db.commit()
    return {"job_id": job.id}


# ---- policy and playbooks -------------------------------------------------------------------

@router.get("/policies")
def policies(who: Reader, db: Db) -> dict[str, Any]:
    rows = [row(p) for p in db.scalars(select(Policy).where(Policy.workspace_id == who.workspace_id).order_by(Policy.version.desc()))]
    decisions = db.scalars(select(PolicyDecision).where(PolicyDecision.workspace_id == who.workspace_id).order_by(PolicyDecision.created_at.desc()).limit(25))
    return {"active": next(p for p in rows if p["active"]), "history": rows, "catalog": [describe(CATALOG[a]) for a in actions_for(who.is_lab)],
            "decisions": [row(d) for d in decisions],
            "agents": [
                {"name": "Investigator", "kind": "model or template", "can": ["Read this incident's evidence", "Read approved runbooks"], "cannot": ["Change state", "Approve", "Read other workspaces"]},
                {"name": "Planner", "kind": "model or runbook", "can": ["Propose typed actions from the catalog"], "cannot": ["Execute", "Approve", "Widen its task scope"]},
                {"name": "Analyst chat", "kind": "model or retrieval", "can": ["Answer with citations"], "cannot": ["Propose or run actions"]},
                {"name": "Policy gateway", "kind": "deterministic code", "can": ["Allow, require review or deny"], "cannot": ["Read model prose"]},
                {"name": "Executor", "kind": "deterministic code", "can": ["Run one approved, unchanged action"], "cannot": ["Choose actions", "Judge success"]},
                {"name": "Verifier", "kind": "deterministic code", "can": ["Read the live target", "Send test requests in the lab"], "cannot": ["Change anything", "Trust the executor's report"]},
            ]}


class PolicyChange(BaseModel):
    settings: PolicySettings
    reason: str = Field(min_length=3, max_length=500)


def _approver_count(db: Any, workspace_id: str) -> int:
    able = [r for r, p in ROLE_PERMISSIONS.items() if "respond" in p]
    return db.scalar(select(func.count()).select_from(Membership).join(User, User.id == Membership.user_id)
                     .where(Membership.workspace_id == workspace_id, Membership.role.in_(able), User.enabled.is_(True))) or 0


@router.post("/policies", status_code=201)
def change_policy(body: PolicyChange, who: Admin, db: Db) -> dict[str, Any]:
    unknown = {*body.settings.enabled_actions, *body.settings.two_person_actions} - set(actions_for(who.is_lab))
    if unknown:
        raise DomainError(422, "unknown_action", f"Not in the catalog: {', '.join(sorted(unknown))}")
    if body.settings.two_person_actions and _approver_count(db, who.workspace_id) < 2:
        raise DomainError(409, "one_approver", "Only one person can approve here, so a two-person rule would block every repair. Add a second responder first.")
    old = active_policy(db, who.workspace_id)
    old.active = False
    db.flush()
    new = Policy(id=new_id("pol"), workspace_id=who.workspace_id, version=old.version + 1, active=True, settings=body.settings.model_dump(),
                 changed_by=who.email, reason=body.reason, created_at=utcnow())
    db.add(new)
    db.flush()
    record(db, who.actor, "policy.changed", "policy", new.id, reason=body.reason, details={"before": old.settings, "after": new.settings})
    db.commit()
    return row(new)


class Simulation(BaseModel):
    proposal: ActionProposal
    incident_id: str | None = None


@router.post("/policies/simulate")
def simulate(body: Simulation, who: Reader, db: Db) -> dict[str, Any]:
    scope = own_incident(db, who, body.incident_id).task_scope if body.incident_id else []
    decision = evaluate(db, who.workspace_id, active_policy(db, who.workspace_id), body.proposal, scope)
    return {**decision.__dict__, "scope": scope}


def _book(book: Runbook, version: RunbookVersion) -> dict[str, Any]:
    kinds = {"account_compromise": ["LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS"], "config_drift": ["LAB_RESTORE_APPROVED_CONFIG"],
             "file_tamper": ["LAB_RESTRICT_SAMPLE_FILE_ACCESS", "LAB_RESTORE_SAMPLE_FILE"], "host_file_change": ["HOST_RESTORE_FILE"],
             "ransomware": ["LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS", "LAB_RESTORE_SAMPLE_FILE"], "session_theft": ["LAB_REVOKE_TEST_SESSIONS"],
             "web_skimmer": ["LAB_RESTORE_APPROVED_PAGE"], **dict.fromkeys(("password_spray", "mfa_fatigue", "data_theft", "rogue_account"), ["LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS"])}
    return {"id": book.id, "title": book.title, "incident_type": book.incident_type, "version": version.version, "passages": version.passages,
            "source": version.source, "content_hash": version.content_hash, "actions": [describe(CATALOG[a]) for a in kinds.get(book.incident_type, [])]}


@router.get("/playbooks")
def playbooks(who: Reader, db: Db) -> dict[str, Any]:
    rows = db.execute(select(Runbook, RunbookVersion).join(RunbookVersion, RunbookVersion.runbook_id == Runbook.id)
                      .where(RunbookVersion.version == Runbook.active_version, Runbook.scope == ("lab" if who.is_lab else "live")).order_by(Runbook.id)).all()
    return {"items": [_book(b, v) for b, v in rows]}


@router.get("/playbooks/{book_id}")
def playbook(book_id: str, who: Reader, db: Db) -> dict[str, Any]:
    book = db.get(Runbook, book_id)
    version = db.scalar(select(RunbookVersion).where(RunbookVersion.runbook_id == book_id, RunbookVersion.version == book.active_version)) if book else None
    if not book or not version:
        raise DomainError(404, "not_found", "That playbook does not exist.")
    return _book(book, version)
