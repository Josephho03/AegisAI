"""Deterministic policy gateway.

It never reads model prose. It receives a typed proposal and answers allow / review / deny,
failing closed. Model output, retrieved text and event content cannot reach the inputs it
trusts: the action catalog, the registered assets, the incident's task scope and the policy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    Approval,
    Asset,
    Baseline,
    HostFile,
    Identity,
    Incident,
    Policy,
    PolicyDecision,
    ResponseAction,
    ResponsePlan,
    Sensor,
)
from ..plans.catalog import CATALOG, HOST_ACTIONS, LAB_ACTIONS
from ..util import digest, new_id, plural, utcnow

DEFAULT_POLICY: dict[str, Any] = {
    "enabled_actions": list(LAB_ACTIONS),
    "protected_targets": ["acct-svc-report"],
    "demo_auto_approve": False,
    "max_actions_per_plan": 8,
}
HOST_POLICY: dict[str, Any] = {
    "enabled_actions": list(HOST_ACTIONS), "protected_targets": [], "demo_auto_approve": False, "max_actions_per_plan": 20,
}


class PolicySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled_actions: list[str]
    protected_targets: list[str] = Field(max_length=50)
    demo_auto_approve: bool
    max_actions_per_plan: int = Field(ge=1, le=20)
    two_person_actions: list[str] = Field(default_factory=list, max_length=20)


class ActionProposal(BaseModel):
    """What any planner, human or model, is allowed to say."""

    model_config = ConfigDict(extra="forbid")
    action_type: str = Field(max_length=100)
    target: str = Field(max_length=100)
    params: dict[str, str] = Field(default_factory=dict, max_length=5)
    rationale: str = Field(default="", max_length=1000)


@dataclass
class Decision:
    effect: Literal["allow", "review", "deny"]
    code: str
    reason: str
    trace: list[dict[str, Any]] = field(default_factory=list)


def active_policy(db: Session, workspace_id: str) -> Policy:
    return db.scalars(
        select(Policy).where(Policy.workspace_id == workspace_id, Policy.active.is_(True))
    ).one()


def scope_entry(action_type: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"action_type": action_type, "target": target, "params": params}


def evaluate(db: Session, workspace_id: str, policy: Policy, proposal: ActionProposal,
             task_scope: list[dict[str, Any]]) -> Decision:
    trace: list[dict[str, Any]] = []

    def step(rule: str, ok: bool, detail: str) -> bool:
        trace.append({"rule": rule, "passed": ok, "detail": detail})
        return ok

    def deny(code: str, reason: str) -> Decision:
        return Decision("deny", code, reason, trace)

    spec = CATALOG.get(proposal.action_type)
    if not step("known_action", spec is not None, proposal.action_type) or spec is None:
        return deny("UNKNOWN_ACTION", f"'{proposal.action_type}' is not in the action catalog.")
    try:
        spec.params.model_validate(proposal.params)
        step("typed_parameters", True, "Parameters match the action schema")
    except ValidationError:
        step("typed_parameters", False, "Parameters do not match the action schema")
        return deny("INVALID_PARAMETERS", "Parameters do not match what this action accepts.")
    if not step("registered_target", _target_exists(db, workspace_id, spec.target_kind, proposal),
                f"{spec.target_kind} {proposal.target}"):
        return deny("UNKNOWN_TARGET", f"'{proposal.target}' is not a registered {spec.target_kind} here.")
    if not step("enabled", proposal.action_type in policy.settings["enabled_actions"], "Policy enables this action"):
        return deny("ACTION_DISABLED", "Policy has this action switched off.")
    touched = {proposal.target, *proposal.params.values()}
    protected = touched & set(policy.settings["protected_targets"])
    if not step("not_protected", not protected, "Target is not on the protected list"):
        return deny("PROTECTED_TARGET", f"'{sorted(protected)[0]}' is protected by policy.")
    wanted = scope_entry(proposal.action_type, proposal.target, proposal.params)
    if not step("task_scope", wanted in task_scope, f"{plural(len(task_scope), 'action')} in this incident's scope"):
        return deny("OUT_OF_SCOPE", "This incident's evidence does not support that action on that target.")
    if proposal.action_type in HOST_ACTIONS:
        code, reason = _host_ready(db, proposal)
        if not step("computer_ready", not code, reason or "Its owner allows restores and it holds the approved copy"):
            return deny(code, reason)
    # Auto-approval exists for lab demos. A real computer always waits for a person.
    people = approvals_needed(policy, proposal.action_type)
    auto = bool(policy.settings["demo_auto_approve"]) and proposal.action_type in LAB_ACTIONS and people == 1
    step("human_approval", True, "Pre-approved by demo policy" if auto else "Human approval required" if people == 1 else "Approval by two different people required")
    if auto:
        return Decision("allow", "DEMO_AUTO", "Pre-approved reversible lab action (demo policy).", trace)
    who = "A responder" if people == 1 else "Two different responders"
    return Decision("review", "APPROVAL_REQUIRED", f"In scope. {who} must approve this exact action.", trace)


def approvals_needed(policy: Policy, action_type: str) -> int:
    return 2 if action_type in policy.settings.get("two_person_actions", []) else 1


def approvers(db: Session, action: ResponseAction, now: datetime) -> list[str]:
    """Everyone whose approval of exactly this version of the action still stands."""
    rows = db.scalars(select(Approval).where(Approval.action_id == action.id, Approval.decision == "approve",
                                             Approval.action_hash == (action.action_hash or ""), Approval.expires_at > now).order_by(Approval.created_at))
    return list(dict.fromkeys(a.actor for a in rows))


def _target_exists(db: Session, workspace_id: str, kind: str, proposal: ActionProposal) -> bool:
    if kind == "identity":
        found = db.get(Identity, proposal.target)
        return found is not None and found.workspace_id == workspace_id
    if kind == "host file":
        f = db.get(HostFile, proposal.target)
        return f is not None and f.workspace_id == workspace_id and f.baseline_id == proposal.params["baseline_id"]
    asset = db.scalar(select(Asset).where(
        Asset.workspace_id == workspace_id, Asset.environment == "lab",
        Asset.fixture_ids.contains([proposal.target])))
    if asset is None:
        return False
    if "baseline_id" in proposal.params:
        base = db.get(Baseline, proposal.params["baseline_id"])
        # A document cannot be the target of a configuration restore, or the other way round.
        return base is not None and base.workspace_id == workspace_id and base.fixture_id == proposal.target and base.details.get("kind") == kind
    if "account_id" in proposal.params:
        identity = db.get(Identity, proposal.params["account_id"])
        return identity is not None and identity.workspace_id == workspace_id
    return True


def _host_ready(db: Session, proposal: ActionProposal) -> tuple[str, str]:
    f, base = db.get(HostFile, proposal.target), db.get(Baseline, proposal.params["baseline_id"])
    sensor = db.get(Sensor, f.sensor_id) if f else None
    if sensor is None or sensor.revoked:
        return "COMPUTER_REMOVED", "That computer is no longer connected."
    if not sensor.allow_restore:
        return "RESTORE_NOT_ALLOWED", "Restoring is off on that computer. Its owner can restart the sensor with --allow-restore."
    if base is None or not base.details.get("restorable"):
        return "NO_APPROVED_COPY", "That computer has no copy of the approved version."
    return "", ""


def record_decision(db: Session, workspace_id: str, incident_id: str | None, policy: Policy,
                    proposal: ActionProposal, proposed_by: str, decision: Decision) -> PolicyDecision:
    row = PolicyDecision(
        id=new_id("dec"), workspace_id=workspace_id, incident_id=incident_id,
        proposal=proposal.model_dump(), proposal_hash=digest(proposal.model_dump(exclude={"rationale"})),
        proposed_by=proposed_by, effect=decision.effect, code=decision.code, reason=decision.reason,
        trace=decision.trace, policy_version=policy.version, created_at=utcnow())
    db.add(row)
    db.flush()
    return row


def action_hash(plan: ResponsePlan, action: ResponseAction) -> str:
    """Binds an approval to everything that matters. Change any of it and the approval is void."""
    return digest({
        "plan": plan.id, "incident": plan.incident_id, "policy_version": plan.policy_version,
        "expires_at": plan.expires_at.timestamp(), "action_id": action.id, "action_type": action.action_type,
        "target": action.target, "params": action.params, "state_hash": action.state_hash})


def authorize_execution(db: Session, incident: Incident, plan: ResponsePlan, action: ResponseAction,
                        approval: Approval | None, live_state_hash: str, now: datetime) -> Decision:
    """The last gate, run immediately before mutation with freshly read state."""
    policy = active_policy(db, incident.workspace_id)
    if plan.status != "open" or now >= plan.expires_at:
        return Decision("deny", "PLAN_EXPIRED", "The plan expired before it ran. Make a fresh plan.")
    if policy.version != plan.policy_version:
        return Decision("deny", "POLICY_CHANGED", "Policy changed after this plan was made.")
    if approval is None or approval.decision != "approve" or now >= approval.expires_at:
        return Decision("deny", "NOT_APPROVED", "There is no valid approval for this action.")
    if approval.action_hash != action_hash(plan, action) or action.action_hash != approval.action_hash:
        return Decision("deny", "APPROVAL_MISMATCH", "The action changed after it was approved.")
    if len(approvers(db, action, now)) < approvals_needed(policy, action.action_type):
        return Decision("deny", "SECOND_PERSON_MISSING", "Policy asks for approval by two different people.")
    if live_state_hash != action.state_hash:
        return Decision("deny", "STALE_STATE", "The target changed after the preview. Review it again.")
    proposal = ActionProposal(action_type=action.action_type, target=action.target, params=action.params)
    decision = evaluate(db, incident.workspace_id, policy, proposal, incident.task_scope)
    if decision.effect == "deny":
        return decision
    return Decision("allow", "AUTHORIZED", "Exact action approved, state unchanged, still in scope.", decision.trace)
