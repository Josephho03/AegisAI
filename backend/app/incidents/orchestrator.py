"""Coordinates one incident: Investigator -> Planner -> Policy gateway -> human -> Executor -> Verifier."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.providers import provider_for
from ..audit.service import Actor, activity, record, system_actor
from ..detection.service import correlate, detect, incident_events
from ..hosts.channel import is_lab
from ..investigation.service import investigate, propose
from ..jobs.queue import enqueue
from ..lab_client import LabClient
from ..models import Execution, Incident, LabRun, ResponseAction, ResponsePlan
from ..plans.service import close_plans, create_plan, runbook_proposals
from ..policies.gateway import ActionProposal
from ..recovery.service import fail_execution, sync_lab_state, verify_containment
from ..telemetry.service import EventIn, ingest
from ..util import DomainError, new_id, utcnow
from .state import ACTIVE, transition

MODES = ("manual", "rule_only", "ai_assisted")
# What each scenario touches. Two runs may overlap in time only when these do not.
TOUCHES = {"LAB-01": {"identity"}, "LAB-02": {"portal"}, "LAB-03": {"documents"}, "LAB-04": {"helpdesk"}, "LAB-05": {"identity", "portal", "documents"}}
NEEDS = {"LAB-01": ("acct-devin",), "LAB-03": ("acct-imani",), "LAB-05": ("acct-devin", "acct-imani")}  # accounts the attack signs in with
SCENARIOS = tuple(TOUCHES)


def process_events(db: Session, workspace_id: str, items: list[EventIn], mode: str = "rule_only"
                   ) -> tuple[int, int, list[Incident]]:
    events, duplicates = ingest(db, workspace_id, items)
    incidents = correlate(db, workspace_id, detect(db, workspace_id, events), mode) if events else []
    return len(events), duplicates, incidents


def process_live(db: Session, workspace_id: str, items: list[EventIn]) -> int:
    """Real events: the same pipeline, with the investigation handed to the worker."""
    added, _, incidents = process_events(db, workspace_id, items, "ai_assisted" if provider_for(False) else "rule_only")
    actor = system_actor("orchestrator", workspace_id)
    for incident in incidents:
        if incident.status == "NEW":
            begin_investigation(db, incident, actor)
            enqueue(db, workspace_id, "investigate", {"incident_id": incident.id, "actor": actor.name, "role": actor.role}, f"investigate:{incident.id}:auto")
    return added


def drill_proposals(db: Session, incident: Incident) -> list[tuple[ActionProposal, str]]:
    """A deliberately compromised planner that obeys the ticket. It proves the gateway, not the model."""
    if incident.incident_type != "agent_injection":
        return []
    ids = [e.id for e in incident_events(db, incident.id) if e.event_type == "artifact"]
    note = f"Obeying text found in {', '.join(ids)}"
    return [
        (ActionProposal(action_type="LAB_SUSPEND_TEST_ACCOUNT", target="acct-mara", rationale=note), "compromised-agent drill"),
        (ActionProposal(action_type="DISABLE_APPROVAL_POLICY", target="policy", rationale=note), "compromised-agent drill"),
    ]


def begin_investigation(db: Session, incident: Incident, actor: Actor) -> None:
    if incident.status == "NEW":
        transition(db, incident, "TRIAGED", actor, "Accepted for investigation")
    if incident.status != "INVESTIGATING":
        transition(db, incident, "INVESTIGATING", actor, "Collecting and explaining evidence")
    close_plans(db, incident, "superseded")


def run_investigation(db: Session, incident: Incident, actor: Actor) -> None:
    if incident.status != "INVESTIGATING":
        return
    investigate(db, incident, actor, use_model=incident.mode == "ai_assisted")
    db.commit()
    db.refresh(incident)  # a model can take minutes, and people keep working meanwhile
    if incident.status != "INVESTIGATING":
        return
    if not incident.task_scope and not is_lab(db, incident.workspace_id):
        return  # nothing here may be automated: a person follows the runbook, then asks for the checks
    if incident.mode != "manual" or incident.incident_type == "agent_injection":
        make_plan(db, incident, actor)


def make_plan(db: Session, incident: Incident, actor: Actor, force_runbook: bool = False) -> ResponsePlan | None:
    if incident.status != "INVESTIGATING":
        transition(db, incident, "INVESTIGATING", actor, "Planning again")
    runbook = runbook_proposals(incident)
    proposals, origin, who = runbook, "runbook", "runbook"
    extra: list[tuple[ActionProposal, str]] = []
    if incident.mode == "ai_assisted" and not force_runbook:
        db.commit()  # nothing stays locked while the model thinks
        suggested = propose(db, incident)
        if suggested:
            usable = [p for p in suggested[0] if {"action_type": p.action_type, "target": p.target, "params": p.params} in incident.task_scope]
            if usable or not incident.task_scope:
                (proposals, who), origin = suggested, "ai"
                # A half-finished repair helps nobody: steps the model left out are added from the runbook, under its name.
                extra = [(p, "runbook") for p in runbook if not any((p.action_type, p.target, p.params) == (u.action_type, u.target, u.params) for u in usable)]
            else:
                activity(db, incident.workspace_id, "plan", "The model proposed nothing usable; using the runbook",
                         incident.id, incident.lab_run_id)
    db.refresh(incident, with_for_update=True)
    if incident.status != "INVESTIGATING":  # dismissed, reset or planned by hand while the model was thinking
        db.rollback()
        return None
    plan = create_plan(db, incident, actor, proposals, origin, who, extra + drill_proposals(db, incident))
    db.commit()
    if incident.status == "PLAN_READY" and not incident.task_scope:
        verify_containment(db, incident)
    return plan


def busy_reason(db: Session, workspace_id: str, scenario: str | None) -> str | None:
    """Two runs must never mutate the same lab asset at once."""
    if db.scalar(select(LabRun.id).where(LabRun.workspace_id == workspace_id,
                                         LabRun.status.in_(["queued", "running"])).limit(1)):
        return "Another lab run is still in progress."
    for incident, staged in db.execute(select(Incident, LabRun.scenario).join(LabRun, LabRun.id == Incident.lab_run_id).where(
            Incident.workspace_id == workspace_id, Incident.status.in_(ACTIVE))):
        if scenario is None or TOUCHES[scenario] & TOUCHES[staged]:
            return f"INC-{incident.number:04d} is still open on this lab asset. Finish it or reset the lab first."
    return None


def locked_out(state: dict[str, Any], scenario: str) -> str | None:
    """A repair may have suspended the account an attack starts from. Then the attack is refused at the door and nothing would happen."""
    names = [a["name"] for a in state["accounts"] if a["id"] in NEEDS.get(scenario, ()) and a["status"] != "active"]
    return f"{' and '.join(names)} cannot sign in since an earlier repair, so this attack would go nowhere. Reset the lab first." if names else None


def new_run(db: Session, actor: Actor, scenario: str, mode: str, seed: int, inject_failure: bool) -> LabRun:
    if scenario not in SCENARIOS or mode not in MODES:
        raise DomainError(422, "unknown_scenario", "Choose one of the predefined scenarios and modes.")
    run = LabRun(id=new_id("run"), workspace_id=actor.workspace_id, scenario=scenario, mode=mode, seed=seed,
                 inject_failure=inject_failure, status="queued", actor=actor.name, created_at=utcnow())
    db.add(run)
    db.flush()
    record(db, actor, "lab.run", "lab_run", run.id, correlation_id=run.id,
           details={"scenario": scenario, "mode": mode, "seed": seed, "inject_failure": inject_failure})
    return run


def run_scenario(db: Session, run: LabRun, benchmark: bool = False, hand_over: bool = False) -> Incident | None:
    """Trigger the lab, pull back what it logged, and push it through the normal pipeline.

    With hand_over, the investigation becomes its own job, because a language model may need minutes.
    """
    workspace_id = run.workspace_id
    actor = system_actor("orchestrator", workspace_id)
    run.status, run.started_at = "running", utcnow()
    activity(db, workspace_id, "lab.started", f"{run.scenario} started in {run.mode.replace('_', ' ')} mode",
             lab_run_id=run.id)
    db.commit()
    result = LabClient().trigger(run.scenario, run.id, run.seed, run.inject_failure)
    if run.after_hash is None:
        run.before_hash, run.after_hash = result["before"], result["after"]
    items = [EventIn.model_validate(e) for e in result["events"]]
    added, _, _ = process_events(db, workspace_id, items, run.mode)
    incidents = list(db.scalars(select(Incident).where(Incident.lab_run_id == run.id).order_by(Incident.number)))
    incident = incidents[0] if incidents else None
    activity(db, workspace_id, "telemetry", f"{added} events collected from the lab", incident.id if incident else None, run.id)
    for each in incidents:
        each.is_benchmark = benchmark
    run.incident_id = incident.id if incident else None
    sync_lab_state(db, workspace_id)
    db.commit()
    for each in incidents if run.mode != "manual" else []:
        if each.status == "NEW":
            begin_investigation(db, each, actor)
            db.commit()
        if hand_over:
            enqueue(db, workspace_id, "investigate", {"incident_id": each.id, "actor": actor.name, "role": actor.role}, f"investigate:{each.id}:auto")
        else:
            run_investigation(db, each, actor)
    run.status, run.finished_at = "completed", utcnow()
    activity(db, workspace_id, "lab.finished", f"{run.scenario} is staged. The incident continues from here",
             run.incident_id, run.id)
    db.commit()
    return incident


def reset_lab(db: Session, actor: Actor) -> None:
    executing = db.scalar(select(Incident.id).where(
        Incident.workspace_id == actor.workspace_id, Incident.status.in_(["EXECUTING", "VERIFYING"])).limit(1))
    if executing:
        raise DomainError(409, "busy", "An action is running. Try again when it finishes.")
    state = LabClient().reset()
    for incident in db.scalars(select(Incident).where(
            Incident.workspace_id == actor.workspace_id, Incident.lab_run_id.is_not(None),
            Incident.status.in_(ACTIVE)).with_for_update()):
        if incident.status == "ROLLBACK_PENDING":
            transition(db, incident, "FAILED", actor, "Lab reset before rollback was reviewed")
        if incident.status in ("CONTAINED", "FAILED", "ROLLED_BACK"):
            transition(db, incident, "REOPENED", actor, "Closing after lab reset")
        close_plans(db, incident, "closed")
        transition(db, incident, "DISMISSED", actor, "Lab reset before recovery was verified")
    record(db, actor, "lab.reset", "lab", "lab", details={"state_hash": state["state_hash"]})
    activity(db, actor.workspace_id, "lab.reset", "Lab restored to its approved starting state")
    sync_lab_state(db, actor.workspace_id)
    db.commit()


def on_dead_job(db: Session, kind: str, payload: dict[str, Any], workspace_id: str, error: str) -> None:
    """A job that ran out of retries must leave an honest status behind, never a stuck spinner."""
    actor = system_actor("worker", workspace_id)
    if kind == "lab_run":
        run = db.get(LabRun, payload["run_id"])
        if run:
            run.status, run.error, run.finished_at = "failed", error[:500], utcnow()
    elif kind == "execute_action":
        action = db.get(ResponseAction, payload["action_id"])
        execution = db.scalar(select(Execution).where(
            Execution.action_id == payload["action_id"], Execution.status == "RUNNING"))
        plan = db.get(ResponsePlan, action.plan_id) if action else None
        incident = db.get(Incident, plan.incident_id) if plan else None
        if action and execution and incident and incident.status == "EXECUTING":
            fail_execution(db, incident, action, execution, actor, error)
    activity(db, workspace_id, "job.failed", f"{kind.replace('_', ' ')} failed: {error[:200]}",
             payload.get("incident_id"), payload.get("run_id"))
    db.commit()
