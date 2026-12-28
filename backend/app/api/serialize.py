from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from ..db import Base
from ..incidents.state import NEXT_STEP
from ..models import Approval, Asset, Execution, Incident, PolicyDecision, ResponsePlan, VerificationCheck
from ..plans.catalog import CATALOG
from ..plans.service import plan_actions
from ..policies.gateway import active_policy, approvals_needed, approvers
from ..util import utcnow


def row(obj: Base, *skip: str) -> dict[str, Any]:
    """Plain column dump; callers name anything that must not leave the server."""
    out = {}
    for column in inspect(obj).mapper.column_attrs:
        if column.key not in skip:
            value = getattr(obj, column.key)
            out[column.key] = value.isoformat() if isinstance(value, datetime) else value
    return out


def _next(incident: Incident) -> str:
    if incident.status == "INVESTIGATING" and incident.incident_type in ("login_attack", "host_account_compromise", "repo_exposure", "host_inventory_change", "rule_match"):
        return "Follow the runbook, then check that it worked"
    return NEXT_STEP[incident.status]


def incident_row(incident: Incident, names: dict[str, str], evidence: int | None = None) -> dict[str, Any]:
    return {**row(incident, "correlation_key"), "ref": f"INC-{incident.number:04d}", "next_step": _next(incident),
            "assets": [{"id": a, "name": names.get(a, a)} for a in incident.asset_ids], "evidence_count": evidence}


def asset_names(db: Session, workspace_id: str) -> dict[str, str]:
    return {i: n for i, n in db.execute(select(Asset.id, Asset.name).where(Asset.workspace_id == workspace_id))}


def plan_row(plan: ResponsePlan) -> dict[str, Any]:
    """`expired`: nobody closed the plan, but its time ran out, so nothing in it can be approved or run any more."""
    return {**row(plan), "expired": plan.status == "open" and utcnow() >= plan.expires_at}


def plan_full(db: Session, plan: ResponsePlan) -> dict[str, Any]:
    incident = db.get_one(Incident, plan.incident_id)
    policy, actions = active_policy(db, incident.workspace_id), []
    for a in plan_actions(db, plan.id):
        spec = CATALOG.get(a.action_type)
        decision = db.get(PolicyDecision, a.decision_id) if a.decision_id else None
        approval = db.scalar(select(Approval).where(Approval.action_id == a.id).order_by(Approval.created_at.desc()).limit(1))
        execution = db.scalar(select(Execution).where(Execution.action_id == a.id).order_by(Execution.started_at.desc()).limit(1))
        checks = list(db.scalars(select(VerificationCheck).where(VerificationCheck.execution_id == execution.id)
                            .order_by(VerificationCheck.created_at, VerificationCheck.name))) if execution else []
        # While it waits, only approvals that still stand count. Afterwards, this is the record of who approved it.
        named = approvers(db, a, utcnow() if a.status == "PROPOSED" else plan.created_at)
        actions.append({**row(a), "title": spec.title if spec else a.action_type.replace("_", " ").capitalize(), "decision": row(decision) if decision else None,
                        "approval": row(approval) if approval else None, "approved_by": named, "approvals_needed": approvals_needed(policy, a.action_type),
                        "execution": row(execution) if execution else None,
                        "checks": [row(c) for c in checks]})
    return {**plan_row(plan), "actions": actions}


def paged(db: Session, stmt: Any, page: int, size: int) -> tuple[list[Any], int]:
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    return list(db.scalars(stmt.offset((page - 1) * size).limit(size))), total
