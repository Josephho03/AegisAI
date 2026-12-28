"""Response plans: proposals in, policy decisions and exact, hash-bound actions out."""

from __future__ import annotations

import difflib
import json
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record
from ..config import get_settings
from ..hosts.channel import is_lab, state_hash
from ..incidents.state import transition
from ..lab_client import LabClient
from ..models import Approval, HostFile, Incident, ResponseAction, ResponsePlan, Runbook
from ..policies.gateway import (
    ActionProposal,
    action_hash,
    active_policy,
    approvals_needed,
    approvers,
    evaluate,
    record_decision,
)
from ..util import DomainError, new_id, plural, utcnow
from .catalog import CATALOG

LIVE = ("PROPOSED", "APPROVED", "EXECUTING")


def preview(action_type: str, target: str, params: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """Dry run: what is there now, what would be there after. Reads only."""
    spec = CATALOG[action_type]
    resource = next(r for r in state["resources"] if r["resource"] == spec.resource(target))
    now = resource["state"]
    if spec.resource_kind == "account":
        before, after = [f"status: {now['status']}"], ["status: suspended"]
    elif spec.resource_kind == "sessions":
        before = [f"session {s}: active" for s in now["active_sessions"]]
        after = [f"session {s}: revoked" for s in now["active_sessions"]]
    elif spec.resource_kind == "acl":
        before = list(now["accounts"])
        after = [a for a in before if a != params["account_id"]]
    else:
        file = state["files"][target]
        before, after = file["content"].splitlines(), file["approved_content"].splitlines()
    diff = [line for line in difflib.ndiff(before, after) if not line.startswith("?")]
    return {
        "resource": resource["resource"], "state_hash": resource["state_hash"], "diff": diff,
        "changes": any(line[0] in "+-" for line in diff), "effect": spec.effect,
        "preconditions": list(spec.preconditions), "checks": list(spec.checks), "rollback": spec.rollback,
        "captured_at": utcnow().isoformat()}


def host_preview(db: Session, action_type: str, target: str) -> dict[str, Any]:
    """Hashes and sizes only: file contents never leave the computer."""
    spec, f = CATALOG[action_type], db.get(HostFile, target)
    if f is None:
        raise DomainError(404, "not_found", "That file is no longer watched.")
    now = f"- now: {f'sha256 {f.live_hash[:32]}, {f.size} bytes' if f.live_hash else 'the file is missing'}"
    return {
        "resource": spec.resource(target), "state_hash": state_hash(f.id, f.live_hash),
        "diff": [f"  {f.path}", now, f"+ approved: sha256 {(f.approved_hash or '')[:32]}"],
        "changes": f.live_hash != f.approved_hash, "effect": spec.effect, "label": f.path,
        "preconditions": list(spec.preconditions), "checks": list(spec.checks), "rollback": spec.rollback,
        "captured_at": utcnow().isoformat()}


def any_preview(db: Session, workspace_id: str, action_type: str, target: str, params: dict[str, Any],
                state: dict[str, Any] | None) -> dict[str, Any]:
    return host_preview(db, action_type, target) if state is None else preview(action_type, target, params, state)


def runbook_proposals(incident: Incident) -> list[ActionProposal]:
    return [ActionProposal(**s, rationale=f"Standard step for {incident.incident_type.replace('_', ' ')}.")
            for s in incident.task_scope]


def create_plan(db: Session, incident: Incident, actor: Actor, proposals: list[ActionProposal], origin: str,
                proposed_by: str, extra: list[tuple[ActionProposal, str]] | None = None) -> ResponsePlan:
    policy = active_policy(db, incident.workspace_id)
    book = db.scalar(select(Runbook).where(Runbook.incident_type == incident.incident_type))
    close_plans(db, incident, "superseded")
    now = utcnow()
    plan = ResponsePlan(
        id=new_id("plan"), incident_id=incident.id, origin=origin,
        runbook_ref=f"{book.id}@{book.active_version}" if book else "none", policy_version=policy.version,
        requested_by=actor.name, status="open", created_at=now,
        expires_at=now + timedelta(minutes=get_settings().plan_ttl_minutes))
    db.add(plan)
    db.flush()
    state = LabClient().state() if is_lab(db, incident.workspace_id) else None
    allowed, seen = 0, set()
    for position, (proposal, who) in enumerate([(p, proposed_by) for p in proposals] + (extra or [])):
        decision = evaluate(db, incident.workspace_id, policy, proposal, incident.task_scope)
        key = json.dumps([proposal.action_type, proposal.target, proposal.params], sort_keys=True)
        if decision.effect != "deny" and (key in seen or allowed >= policy.settings["max_actions_per_plan"]):
            decision.effect, decision.code = "deny", "DUPLICATE_OR_LIMIT"
            decision.reason = "Duplicate action, or more actions than one plan may contain."
        seen.add(key)
        row = record_decision(db, incident.workspace_id, incident.id, policy, proposal, who, decision)
        action = ResponseAction(
            id=new_id("act"), plan_id=plan.id, position=position, action_type=proposal.action_type,
            target=proposal.target, params=proposal.params, rationale=proposal.rationale, proposed_by=who,
            status="DENIED", decision_id=row.id, preview={})
        if decision.effect != "deny":
            allowed += 1
            action.status = "PROPOSED"
            action.preview = any_preview(db, incident.workspace_id, action.action_type, action.target, action.params, state)
            action.state_hash = action.preview["state_hash"]
            action.action_hash = action_hash(plan, action)
        db.add(action)
        db.flush()
        if decision.effect == "deny":
            record(db, Actor(who, "agent", incident.workspace_id), "policy.denied", "action", action.id, "denied",
                   decision.reason, incident.lab_run_id or "",
                   {"code": decision.code, "action_type": proposal.action_type, "target": proposal.target,
                    "incident": incident.id})
            activity(db, incident.workspace_id, "policy.denied",
                     f"Denied {proposal.action_type} on {proposal.target}: {decision.code}", incident.id,
                     incident.lab_run_id, code=decision.code)
        elif decision.effect == "allow":
            _approve(db, plan, action, Actor("policy:demo-auto", "policy", incident.workspace_id), decision.reason)
    record(db, actor, "plan.created", "plan", plan.id, correlation_id=incident.lab_run_id or "",
           details={"incident": incident.id, "origin": origin, "allowed": allowed})
    transition(db, incident, "PLAN_READY", actor, f"Plan from {origin} with {plural(allowed, 'permitted action')}")
    if allowed:
        transition(db, incident, "AWAITING_APPROVAL", actor, "Each action needs a decision")
    return plan


def close_plans(db: Session, incident: Incident, status: str) -> None:
    for plan in db.scalars(select(ResponsePlan).where(
            ResponsePlan.incident_id == incident.id, ResponsePlan.status == "open")):
        plan.status = status
        for action in db.scalars(select(ResponseAction).where(
                ResponseAction.plan_id == plan.id, ResponseAction.status.in_(["PROPOSED", "APPROVED"]))):
            action.status = "EXPIRED"


def load_action(db: Session, workspace_id: str, action_id: str, lock: bool = False
                ) -> tuple[Incident, ResponsePlan, ResponseAction]:
    stmt = (select(Incident, ResponsePlan, ResponseAction)
            .join(ResponsePlan, ResponsePlan.incident_id == Incident.id)
            .join(ResponseAction, ResponseAction.plan_id == ResponsePlan.id)
            .where(ResponseAction.id == action_id, Incident.workspace_id == workspace_id))
    row = db.execute(stmt.with_for_update() if lock else stmt).first()
    if not row:
        raise DomainError(404, "not_found", "That action does not exist.")
    return row[0], row[1], row[2]


def current_approval(db: Session, action_id: str) -> Approval | None:
    return db.scalar(select(Approval).where(Approval.action_id == action_id)
                     .order_by(Approval.created_at.desc()).limit(1))


def _approve(db: Session, plan: ResponsePlan, action: ResponseAction, actor: Actor, reason: str, needed: int = 1) -> None:
    db.add(Approval(id=new_id("apr"), action_id=action.id, action_hash=action.action_hash or "", actor=actor.name,
                    actor_role=actor.role, decision="approve", reason=reason, created_at=utcnow(),
                    expires_at=plan.expires_at))
    db.flush()
    if len(approvers(db, action, utcnow())) >= needed:
        action.status = "APPROVED"
        db.flush()


def expired(db: Session, plan: ResponsePlan, workspace_id: str) -> bool:
    """Nobody closed the plan, but nothing in it can be approved or run any more: its time ran out, or it was made under another policy."""
    return plan.status == "open" and (utcnow() >= plan.expires_at or plan.policy_version != active_policy(db, workspace_id).version)


def decide(db: Session, actor: Actor, action_id: str, decision: str, reason: str, reviewed_hash: str
           ) -> tuple[Incident, ResponseAction]:
    """Record a human decision on the exact action the reviewer saw."""
    incident, plan, action = load_action(db, actor.workspace_id, action_id, lock=True)
    if incident.status != "AWAITING_APPROVAL" or action.status != "PROPOSED":
        raise DomainError(409, "not_reviewable", f"This action is {action.status.lower()} and cannot be reviewed now.")
    if plan.status != "open" or expired(db, plan, incident.workspace_id):
        raise DomainError(409, "plan_expired", "This plan is too old to approve, because the system or the policy may have changed since it was made. Make a fresh plan and review that one.")
    if reviewed_hash != action.action_hash or action_hash(plan, action) != action.action_hash:
        raise DomainError(409, "action_changed", "The action differs from the one you reviewed. Reload and review again.")
    needed = approvals_needed(active_policy(db, incident.workspace_id), action.action_type)
    if decision == "approve":
        if actor.name in approvers(db, action, utcnow()):
            raise DomainError(409, "second_person_needed", "You already approved this. Policy asks for a second person.")
        _approve(db, plan, action, actor, reason, needed)
    else:
        db.add(Approval(id=new_id("apr"), action_id=action.id, action_hash=action.action_hash or "",
                        actor=actor.name, actor_role=actor.role, decision="reject", reason=reason,
                        created_at=utcnow(), expires_at=plan.expires_at))
        action.status = "REJECTED"
    record(db, actor, f"action.{decision}", "action", action.id, reason=reason,
           correlation_id=incident.lab_run_id or "",
           details={"incident": incident.id, "action_hash": action.action_hash, "action_type": action.action_type})
    waiting = " and a second person must approve too" if decision == "approve" and action.status == "PROPOSED" else ""
    activity(db, incident.workspace_id, f"action.{decision}",
             f"{actor.name} {'approved' if decision == 'approve' else 'rejected'} {CATALOG[action.action_type].title.lower()}{waiting}",
             incident.id, incident.lab_run_id, action_id=action.id)
    return incident, action


def plan_actions(db: Session, plan_id: str) -> list[ResponseAction]:
    return list(db.scalars(select(ResponseAction).where(ResponseAction.plan_id == plan_id)
                           .order_by(ResponseAction.position)))
