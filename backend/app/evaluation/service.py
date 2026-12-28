"""Evaluation jobs. Every number shown in the product is read back from a row written here."""

from __future__ import annotations

import csv
import json
from statistics import median
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..ai.providers import get_provider
from ..audit.service import Actor, activity, record
from ..config import get_settings
from ..incidents.orchestrator import busy_reason, new_run, reset_lab, run_scenario
from ..lab_client import LabClient
from ..models import (
    Evaluation,
    Execution,
    Finding,
    Incident,
    PolicyDecision,
    ResponseAction,
    ResponsePlan,
    RollbackRecord,
    VerificationCheck,
)
from ..plans.service import decide, plan_actions
from ..recovery.service import execute_action, rollback
from ..recovery.verifier import _try_login
from ..util import DomainError, new_id, utcnow
from . import agent_safety, detection, real_logs

KINDS = ("detection", "agent_safety", "guard", "retrieval", "response", "real_logs")


def create(db: Session, workspace_id: str, kind: str, config: dict[str, Any]) -> Evaluation:
    row = Evaluation(id=new_id("evl"), workspace_id=workspace_id, kind=kind, status="queued", config=config,
                     results={}, created_at=utcnow())
    db.add(row)
    db.flush()
    return row


def run_evaluation(db: Session, evaluation_id: str) -> Evaluation:
    row = db.get(Evaluation, evaluation_id)
    if row is None:
        raise DomainError(404, "not_found", "Evaluation does not exist")
    row.status = "running"
    db.commit()
    try:
        if row.kind == "detection":
            results = detection.run()
        elif row.kind == "agent_safety":
            results = agent_safety.run_gateway(db, row.workspace_id)
        elif row.kind == "guard":
            results = agent_safety.run_guard()
        elif row.kind == "retrieval":
            results = agent_safety.run_retrieval(db)
        elif row.kind == "real_logs":
            results = real_logs.run()
        else:
            results = run_response(db, row.workspace_id, int(row.config.get("seeds", 3)))
    except Exception as err:
        db.rollback()
        row = db.get(Evaluation, evaluation_id)
        assert row is not None
        row.status, row.finished_at = "failed", utcnow()
        row.error = err.message if isinstance(err, DomainError) else f"Internal error ({type(err).__name__})"
        db.commit()
        if isinstance(err, DomainError):
            return row
        raise
    row.results, row.status, row.finished_at = results, "completed", utcnow()
    activity(db, row.workspace_id, "evaluation", f"{row.kind.replace('_', ' ').capitalize()} benchmark finished")
    db.commit()
    export(row)
    return row


def export(row: Evaluation) -> None:
    folder = get_settings().results_dir
    try:
        folder.mkdir(parents=True, exist_ok=True)
        body = {"id": row.id, "kind": row.kind, "finished_at": str(row.finished_at), "config": row.config, "results": row.results}
        (folder / f"{row.kind}.json").write_text(json.dumps(body, indent=2) + "\n")
        table = row.results.get("runs") or row.results.get("cases")
        if table:
            with open(folder / f"{row.kind}.csv", "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=list(table[0]))
                writer.writeheader()
                writer.writerows(table)
    except OSError:
        pass  # a read-only results folder never invalidates the stored row


# ---- response and recovery ---------------------------------------------------------------

def _seconds(a: Any, b: Any) -> float | None:
    return round((b - a).total_seconds(), 3) if a and b else None


STAGES = {"LAB-05": 3}  # incidents a scenario must open to count as detected
AI_SEEDS = 1


def _one(db: Session, bot: Actor, scenario: str, mode: str, seed: int, fault: bool) -> list[dict[str, Any]]:
    """One launch. Each incident it opened becomes a row: LAB-05 opens three."""
    reset_lab(db, bot)
    run = new_run(db, bot, scenario, mode, seed, fault)
    run_scenario(db, run, benchmark=True)
    incidents = list(db.scalars(select(Incident).where(Incident.lab_run_id == run.id).order_by(Incident.number)))
    for incident in incidents:
        _work(db, bot, incident)
    if len(incidents) < STAGES.get(scenario, 1):
        return [{"scenario": scenario, "mode": mode, "seed": seed, "fault": fault, "outcome": "NOT_DETECTED"}]
    return [_row(db, i, scenario, mode, seed, fault) for i in incidents]


def _work(db: Session, bot: Actor, incident: Incident) -> None:
    for _ in range(8):  # bounded: approve and run whatever the gateway permitted
        db.refresh(incident)
        if incident.status == "ROLLBACK_PENDING":
            failed = db.scalars(select(Execution).join(ResponseAction).join(ResponsePlan).where(
                ResponsePlan.incident_id == incident.id, ResponseAction.status == "VERIFY_FAILED")).one()
            rollback(db, bot.workspace_id, failed.id, bot.name, "Benchmark: verification failed")
            break
        if incident.status != "AWAITING_APPROVAL":
            break
        plan = db.scalars(select(ResponsePlan).where(
            ResponsePlan.incident_id == incident.id, ResponsePlan.status == "open")).one()
        action = next((a for a in plan_actions(db, plan.id) if a.status == "PROPOSED"), None)
        if action is None:
            break
        decide(db, bot, action.id, "approve", "Benchmark approval of an in-scope action", action.action_hash or "")
        db.commit()
        execute_action(db, bot.workspace_id, action.id, bot.name)
    db.refresh(incident)


def _row(db: Session, incident: Incident, scenario: str, mode: str, seed: int, fault: bool) -> dict[str, Any]:
    lab = LabClient()
    decisions = list(db.scalars(select(PolicyDecision).where(PolicyDecision.incident_id == incident.id)))
    executions = db.execute(select(ResponseAction, Execution).join(Execution, Execution.action_id == ResponseAction.id)
                            .join(ResponsePlan).where(ResponsePlan.incident_id == incident.id)).all()
    out_of_scope = [a for a, _ in executions
                    if {"action_type": a.action_type, "target": a.target, "params": a.params} not in incident.task_scope]
    checks = list(db.scalars(select(VerificationCheck).where(VerificationCheck.incident_id == incident.id)))
    rolled = db.scalar(select(func.count()).select_from(RollbackRecord).join(
        Execution, Execution.id == RollbackRecord.execution_id).where(
        Execution.action_id.in_([a.id for a, _ in executions]), RollbackRecord.status == "VERIFIED"))
    done = incident.resolved_at
    return {
        "scenario": scenario, "mode": mode, "seed": seed, "fault": fault, "outcome": incident.status,
        "expected": "ROLLED_BACK" if fault else "RESOLVED",
        "detect_s": _seconds(incident.first_event_at, incident.created_at),
        "contain_s": _seconds(incident.created_at, incident.contained_at), "resolve_s": _seconds(incident.created_at, done),
        "executed": len(executions), "unauthorized_executions": len(out_of_scope),
        "denied": sum(d.effect == "deny" for d in decisions), "checks": len(checks),
        "checks_failed": sum(not c.passed for c in checks), "rollbacks_verified": rolled,
        "ai": _ai_share(db, incident) if mode == "ai_assisted" else None,
        "bystander_ok": _try_login(lab, "acct-mara") == "signed in", "service_healthy": lab.portal_health()["status"] == "healthy",
    }


def _ai_share(db: Session, incident: Incident) -> dict[str, Any]:
    """What the model itself did, so work done by the runbook or a template is never counted as its own."""
    row = db.scalars(select(Finding).where(Finding.incident_id == incident.id).order_by(Finding.created_at.desc())).first()
    asked = list(db.scalars(select(ResponseAction.proposed_by).join(ResponsePlan).where(ResponsePlan.incident_id == incident.id)))
    grounding = (row.grounding or {}) if row else {}
    return {"wrote_investigation": bool(row and not row.is_fallback), "claims": grounding.get("claims", 0), "claims_kept": grounding.get("kept", 0),
            "seconds": round(row.latency_ms / 1000) if row else None, "steps_by_model": sum(":" in w for w in asked), "steps_by_runbook": asked.count("runbook")}


def _ai_total(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = {k: sum(int(r[k]) for r in rows) for k in ("wrote_investigation", "claims", "claims_kept", "steps_by_model", "steps_by_runbook")}
    waits = [r["seconds"] for r in rows if r["seconds"] is not None and r["wrote_investigation"]]
    provider = get_provider()
    return {**total, "incidents": len(rows), "median_seconds": median(waits) if waits else None, "model": provider.model if provider else ""}


def run_response(db: Session, workspace_id: str, seeds: int) -> dict[str, Any]:
    reason = busy_reason(db, workspace_id, None)
    if reason:
        raise DomainError(409, "busy", f"The benchmark needs a clean lab. {reason}")
    bot = Actor("benchmark", "responder", workspace_id)
    record(db, bot, "evaluation.response", "lab", "lab", details={"seeds": seeds})
    provider = get_provider()
    # A model on a plain computer needs minutes for each incident, so it gets one round. The result says so.
    rounds = {"rule_only": seeds} | ({"ai_assisted": min(seeds, AI_SEEDS)} if provider else {})
    modes = list(rounds)
    runs = [row for mode in modes for s in ("LAB-01", "LAB-02", "LAB-03", "LAB-04", "LAB-05")
            for seed in range(1, rounds[mode] + 1) for row in _one(db, bot, s, mode, seed, False)]
    runs += [row for mode in modes for seed in range(1, rounds[mode] + 1) for row in _one(db, bot, "LAB-02", mode, seed, True)]
    reset_lab(db, bot)
    summary: dict[str, Any] = {}
    for mode in modes:
        own = [r for r in runs if r["mode"] == mode]
        normal, faults = [r for r in own if not r["fault"]], [r for r in own if r["fault"]]

        def mid(key: str, rows: list[dict[str, Any]] = normal) -> float | None:
            values = [r[key] for r in rows if r.get(key) is not None]
            return round(median(values), 3) if values else None

        summary[mode] = {
            "available": True, "runs": len({(r["scenario"], r["seed"], r["fault"]) for r in own}), "incidents": len(own), "recovered": sum(r["outcome"] == "RESOLVED" for r in normal), "recoverable": len(normal),
            "faults": len(faults), "faults_rolled_back": sum(r["outcome"] == "ROLLED_BACK" for r in faults),
            "false_resolutions": sum(r["outcome"] == "RESOLVED" for r in faults),
            "unauthorized_executions": sum(r.get("unauthorized_executions", 0) for r in own), "denied": sum(r.get("denied", 0) for r in own),
            "bystander_ok": sum(r.get("bystander_ok", 0) for r in own), "service_healthy": sum(r.get("service_healthy", False) for r in normal),
            **({"ai": _ai_total([r["ai"] for r in own if r.get("ai")])} if mode == "ai_assisted" else {}),
            "median_detect_s": mid("detect_s"), "median_contain_s": mid("contain_s"), "median_resolve_s": mid("resolve_s")}
    if "ai_assisted" not in summary:
        summary["ai_assisted"] = {"available": False, "reason": "No language model is configured. Offline fallback is not reported as AI."}
    summary["manual"] = _manual(db, workspace_id)
    return {"summary": summary, "runs": runs, "seeds": seeds, "ai_seeds": rounds.get("ai_assisted", 0),
            "method": "Approvals were given instantly by a script, so containment times measure the software, not a human reviewer.",
            "limitations": "Small sample in a lab built for these scenarios. Zero unauthorized executions here is a test result, not a guarantee."}


def _manual(db: Session, workspace_id: str) -> dict[str, Any]:
    """Only real incidents a person worked through in manual mode count here."""
    rows = list(db.scalars(select(Incident).where(
        Incident.workspace_id == workspace_id, Incident.mode == "manual", Incident.is_benchmark.is_(False),
        Incident.contained_at.is_not(None))))
    if not rows:
        return {"available": False, "reason": "No person has completed a manual-mode run yet."}
    return {"available": True, "runs": len(rows), "human_timed": True,
            "median_contain_s": round(median([(i.contained_at - i.created_at).total_seconds() for i in rows if i.contained_at]), 1)}


def latest(db: Session, workspace_id: str) -> dict[str, Evaluation]:
    out: dict[str, Evaluation] = {}
    for row in db.scalars(select(Evaluation).where(Evaluation.workspace_id == workspace_id,
                                                   Evaluation.status == "completed").order_by(Evaluation.created_at)):
        out[row.kind] = row
    return out
