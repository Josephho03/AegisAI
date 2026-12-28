"""Execution, verification and rollback. Runs only in the worker, which holds the execute token."""

from __future__ import annotations

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record, system_actor
from ..hosts.channel import channel_for, is_lab
from ..hosts.service import refresh_health
from ..incidents.state import transition
from ..lab_client import LabClient
from ..models import (
    Asset,
    Execution,
    HostFile,
    Identity,
    Incident,
    ResponseAction,
    ResponsePlan,
    RollbackRecord,
    Sensor,
    Snapshot,
)
from ..plans.catalog import CATALOG, ROLLBACK_ACTION
from ..plans.service import LIVE, close_plans, current_approval, load_action, plan_actions
from ..policies.gateway import authorize_execution
from ..util import DomainError, new_id, plural, utcnow
from . import verifier

RETRYABLE = {"lab_unavailable"}


def _where(db: Session, target: str) -> str:
    """The path of a real file, or the lab's own name for its target."""
    return db.scalar(select(HostFile.path).where(HostFile.id == target)) or target


def sync_lab_state(db: Session, workspace_id: str, lab: LabClient | None = None, health: bool = True) -> None:
    """Refresh displayed account status and asset health from what the lab reports now."""
    if not is_lab(db, workspace_id):
        for sensor in db.scalars(select(Sensor).where(Sensor.workspace_id == workspace_id)):
            refresh_health(db, sensor)
        return
    lab = lab or LabClient()
    state = lab.state()
    known = {i.id: i for i in db.scalars(select(Identity).where(Identity.workspace_id == workspace_id))}
    for account in state["accounts"]:
        identity = known.pop(account["id"], None)
        if identity is None:  # an account that appeared after setup: it can be investigated and shut out, but nobody approved it
            db.add(Identity(id=account["id"], workspace_id=workspace_id, name=account["name"], kind="unapproved", status=account["status"], permissions=[]))
        else:
            identity.status = account["status"]
    for gone in known.values():
        gone.status = "removed"
    db.flush()
    if not health:  # a mystery is open: the health of a system would give it away
        return
    for asset in db.scalars(select(Asset).where(Asset.workspace_id == workspace_id, Asset.environment == "lab")):
        files = [state["files"][f] for f in asset.fixture_ids if f in state["files"]]
        broken = any(f.get("schema_errors") for f in files)
        drifted = any(not f["matches_baseline"] for f in files)
        if asset.id == "asset-identity":
            drifted = any(a["status"] != "active" for a in state["accounts"])
        asset.health = "unhealthy" if broken else "degraded" if drifted else "healthy"


def execute_action(db: Session, workspace_id: str, action_id: str, actor_name: str) -> str:
    lab, worker = channel_for(db, workspace_id), system_actor("executor", workspace_id)
    incident, plan, action = load_action(db, workspace_id, action_id, lock=True)
    if action.status not in ("APPROVED", "EXECUTING"):
        return f"skipped: action is {action.status}"
    resource = verifier.resource_of(action)
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:r))"), {"r": resource})
    approval = current_approval(db, action.id)
    key = f"{approval.id if approval else 'none'}:{action.id}"
    execution = db.scalar(select(Execution).where(Execution.idempotency_key == key))

    if execution is None:
        decision = authorize_execution(db, incident, plan, action, approval, lab.resource(resource)["state_hash"], utcnow())
        if decision.effect != "allow" or incident.status != "AWAITING_APPROVAL":
            reason = decision.reason if decision.effect != "allow" else f"Incident is {incident.status}."
            action.status = "BLOCKED"
            record(db, worker, "action.blocked", "action", action.id, "denied", reason, incident.lab_run_id or "",
                   {"code": decision.code, "incident": incident.id})
            activity(db, workspace_id, "policy.denied", f"Execution blocked: {reason}", incident.id,
                     incident.lab_run_id, code=decision.code)
            db.commit()
            return f"blocked: {decision.code}"
        execution = Execution(id=new_id("exe"), action_id=action.id, idempotency_key=key, actor=actor_name,
                              status="RUNNING", started_at=utcnow())
        db.add(execution)
        action.status = "EXECUTING"
        transition(db, incident, "EXECUTING", worker, f"{CATALOG[action.action_type].title} on {_where(db, action.target)}")
        db.commit()  # durable intent: a restarted worker replays the same idempotency key
    elif execution.status != "RUNNING":
        return "skipped: already executed"
    else:
        execution.attempt += 1
        db.commit()  # hold no lock while waiting for the target

    try:
        result = lab.act(action.action_type, action.target, action.params, action.state_hash or "", key)
    except DomainError as err:
        if err.code in RETRYABLE:
            db.commit()
            raise
        fail_execution(db, incident, action, execution, worker, err.message)
        return f"failed: {err.code}"

    if db.get(Snapshot, result["snapshot_id"]) is None:
        db.add(Snapshot(id=result["snapshot_id"], resource=result["resource"], state_hash=result["pre_state_hash"],
                        created_at=utcnow()))
        db.flush()
    execution.status, execution.snapshot_id = "EXECUTED", result["snapshot_id"]
    execution.pre_state_hash, execution.post_state_hash = result["pre_state_hash"], result["post_state_hash"]
    execution.finished_at = utcnow()
    execution.duration_ms = (execution.finished_at - execution.started_at).total_seconds() * 1000
    record(db, worker, "action.executed", "action", action.id, correlation_id=incident.lab_run_id or "",
           details={"execution": execution.id, "replayed": result["replayed"], "pre": result["pre_state_hash"],
                    "post": result["post_state_hash"], "requested_by": actor_name})
    transition(db, incident, "VERIFYING", worker, "Change made. Running independent checks")
    db.commit()
    verify_execution(db, lab, incident, plan, action, execution)
    sync_lab_state(db, workspace_id, lab)
    db.commit()
    return "done"


def fail_execution(db: Session, incident: Incident, action: ResponseAction, execution: Execution, actor: Actor,
                   message: str) -> None:
    execution.status, execution.error, execution.finished_at = "FAILED", message, utcnow()
    action.status = "FAILED"
    record(db, actor, "action.failed", "action", action.id, "failure", message, incident.lab_run_id or "")
    transition(db, incident, "FAILED", actor, f"Execution failed: {message}")
    db.commit()


def verify_execution(db: Session, lab: LabClient, incident: Incident, plan: ResponsePlan, action: ResponseAction,
                     execution: Execution) -> bool:
    who = system_actor("verifier", incident.workspace_id)
    passed = verifier.save(db, incident.id, "action", verifier.check_action(db, lab, action), execution.id)
    record(db, who, "action.verified", "execution", execution.id, "success" if passed else "failure",
           correlation_id=incident.lab_run_id or "", details={"incident": incident.id})
    title = CATALOG[action.action_type].title
    if not passed:
        action.status = "VERIFY_FAILED"
        transition(db, incident, "ROLLBACK_PENDING", who, f"{title}: verification failed. Remaining actions stopped")
        db.commit()
        return False
    action.status = "VERIFIED"
    if incident.contained_at is None:
        incident.contained_at = utcnow()
    activity(db, incident.workspace_id, "verification", f"{title}: checks passed", incident.id, incident.lab_run_id)
    db.flush()
    settle(db, lab, incident, plan, who)
    db.commit()
    return True


def settle(db: Session, lab: LabClient, incident: Incident, plan: ResponsePlan, actor: Actor) -> None:
    """Decide what the incident is now, from what actually happened to its actions."""
    actions = [a for a in plan_actions(db, plan.id) if a.status != "DENIED"]
    states = [a.status for a in actions]
    if any(s in LIVE for s in states):
        if incident.status == "VERIFYING":
            left = sum(s in LIVE for s in states)
            transition(db, incident, "AWAITING_APPROVAL", actor, f"{plural(left, 'action')} still to complete")
        return
    if states and all(s == "VERIFIED" for s in states):
        # Re-run every check together: a later action must not have undone an earlier one.
        checks = [c for a in actions for c in verifier.check_action(db, lab, a)] + verifier.check_rest(lab, incident, actions)
        plan.status = "completed"
        if verifier.save(db, incident.id, "final", checks):
            transition(db, incident, "RESOLVED", actor, f"All {len(checks)} independent checks passed")
        else:
            transition(db, incident, "FAILED", actor, "A final check failed after all actions ran")
    elif "VERIFIED" in states:
        plan.status = "closed"
        transition(db, incident, "CONTAINED", actor, "Some actions were verified; others were not carried out")
    else:
        plan.status = "closed"
        transition(db, incident, "INVESTIGATING", actor, "Every proposed action was rejected or blocked")


def verify_containment(db: Session, incident: Incident) -> bool:
    who = system_actor("verifier", incident.workspace_id)
    transition(db, incident, "VERIFYING", who, "Checking that nothing was changed")
    passed = verifier.save(db, incident.id, "containment", verifier.check_containment(db, LabClient(), incident))
    if passed:
        incident.contained_at = incident.contained_at or utcnow()
        transition(db, incident, "RESOLVED", who, "Denied actions left the lab unchanged")
    else:
        transition(db, incident, "FAILED", who, "Containment could not be confirmed")
    close_plans(db, incident, "completed" if passed else "closed")
    db.commit()
    return passed


def rollback(db: Session, workspace_id: str, execution_id: str, actor_name: str, reason: str) -> str:
    lab, worker = channel_for(db, workspace_id), system_actor("executor", workspace_id)
    execution = db.get(Execution, execution_id)
    if execution is None or execution.snapshot_id is None:
        raise DomainError(404, "not_found", "That execution has no snapshot to restore.")
    incident, plan, action = load_action(db, workspace_id, execution.action_id, lock=True)
    rec = db.scalar(select(RollbackRecord).where(RollbackRecord.execution_id == execution.id))
    if incident.status != "ROLLBACK_PENDING" or (rec and rec.status != "RUNNING"):
        return "skipped"
    if rec is None:
        rec = RollbackRecord(id=new_id("rbk"), execution_id=execution.id, snapshot_id=execution.snapshot_id,
                             requested_by=actor_name, reason=reason, status="RUNNING", created_at=utcnow())
        db.add(rec)
        db.commit()
    result = lab.rollback(execution.snapshot_id, f"rollback:{execution.id}")
    snapshot = db.get(Snapshot, execution.snapshot_id)
    live = lab.resource(result["resource"])["state_hash"]
    passed = verifier.save(db, incident.id, "rollback", [verifier.Check(
        "State hash equals the snapshot", snapshot is not None and live == snapshot.state_hash,
        snapshot.state_hash if snapshot else "missing", live)], execution.id)
    rec.status, rec.finished_at = ("VERIFIED" if passed else "FAILED"), utcnow()
    record(db, worker, "action.rolled_back", "execution", execution.id, "success" if passed else "failure", reason,
           incident.lab_run_id or "", {"action_type": ROLLBACK_ACTION, "requested_by": actor_name})
    if passed:
        action.status = "ROLLED_BACK"
        transition(db, incident, "ROLLED_BACK", worker, "Snapshot restored and verified. The incident is still unresolved")
    else:
        transition(db, incident, "FAILED", worker, "Rollback could not be verified. Manual work is required")
    close_plans(db, incident, "closed")
    sync_lab_state(db, workspace_id, lab)
    db.commit()
    return "done"
