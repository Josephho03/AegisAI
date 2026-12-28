"""Incidents, investigation, response and recovery."""

from __future__ import annotations

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base
from .base import Json, Pk, Str, Ts, TsNull, Ws


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_sev", "workspace_id", "status", "severity"),
        UniqueConstraint("workspace_id", "number", name="incident_number_unique"),
    )
    id: Mapped[Pk]
    number: Mapped[int]
    workspace_id: Mapped[Ws]
    title: Mapped[Str]
    incident_type: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(30), default="NEW")
    severity: Mapped[str] = mapped_column(String(20))
    severity_reason: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    mode: Mapped[str] = mapped_column(String(20), default="rule_only")
    source_type: Mapped[str] = mapped_column(String(20))
    correlation_key: Mapped[str] = mapped_column(String(200), index=True)
    asset_ids: Mapped[Json] = mapped_column(default=list)
    identity_ids: Mapped[Json] = mapped_column(default=list)
    task_scope: Mapped[Json] = mapped_column(default=list)
    lab_run_id: Mapped[str | None] = mapped_column(String(64), index=True)
    first_event_at: Mapped[Ts]
    created_at: Mapped[Ts]
    updated_at: Mapped[Ts]
    contained_at: Mapped[TsNull]
    resolved_at: Mapped[TsNull]
    status_reason: Mapped[str] = mapped_column(Text, default="")
    verdict: Mapped[str] = mapped_column(String(20), default="")  # what a person decided: false_alarm | expected | real
    notes: Mapped[Json] = mapped_column(default=list)
    is_benchmark: Mapped[bool] = mapped_column(Boolean, default=False)
    assignee_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))


class IncidentTransition(Base):
    __tablename__ = "incident_transitions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    from_status: Mapped[str] = mapped_column(String(30))
    to_status: Mapped[str] = mapped_column(String(30))
    actor: Mapped[Str]
    reason: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[Ts]


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"
    __table_args__ = (UniqueConstraint("incident_id", "ref_type", "ref_id", name="evidence_unique"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    ref_type: Mapped[str] = mapped_column(String(20))  # event | detection
    ref_id: Mapped[Str]
    note: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[Ts]


class Relationship(Base):
    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint("incident_id", "source_ref", "target_ref", "relation", name="relationship_unique"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[Ws]
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    source_ref: Mapped[Str]
    target_ref: Mapped[Str]
    relation: Mapped[str] = mapped_column(String(40))
    basis: Mapped[str] = mapped_column(String(20))  # observed | derived
    evidence_ids: Mapped[Json] = mapped_column(default=list)
    at: Mapped[Ts]


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[Pk]
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    body: Mapped[Json]
    provider: Mapped[Str]
    model: Mapped[Str]
    is_fallback: Mapped[bool] = mapped_column(Boolean)
    input_hash: Mapped[Str]
    grounding: Mapped[Json] = mapped_column(default=dict)
    retrieved: Mapped[Json] = mapped_column(default=list)
    latency_ms: Mapped[float] = mapped_column(Float, default=0)
    usage: Mapped[Json] = mapped_column(default=dict)
    status: Mapped[str] = mapped_column(String(20), default="current")  # current | rejected | superseded
    created_at: Mapped[Ts]


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[Pk]
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("findings.id"))
    actor: Mapped[Str]
    label: Mapped[str] = mapped_column(String(30))
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[Ts]


class ResponsePlan(Base):
    __tablename__ = "response_plans"
    id: Mapped[Pk]
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    origin: Mapped[str] = mapped_column(String(30))  # runbook | ai | analyst
    runbook_ref: Mapped[Str]
    policy_version: Mapped[int]
    requested_by: Mapped[Str]
    status: Mapped[str] = mapped_column(String(20), default="open")
    created_at: Mapped[Ts]
    expires_at: Mapped[Ts]


class ResponseAction(Base):
    __tablename__ = "response_actions"
    id: Mapped[Pk]
    plan_id: Mapped[str] = mapped_column(ForeignKey("response_plans.id"), index=True)
    position: Mapped[int]
    action_type: Mapped[Str]
    target: Mapped[Str]
    params: Mapped[Json] = mapped_column(default=dict)
    rationale: Mapped[str] = mapped_column(Text, default="")
    proposed_by: Mapped[Str]
    status: Mapped[str] = mapped_column(String(30), index=True)
    state_hash: Mapped[str | None] = mapped_column(String(64))
    action_hash: Mapped[str | None] = mapped_column(String(64))
    preview: Mapped[Json] = mapped_column(default=dict)
    decision_id: Mapped[str | None] = mapped_column(String(64))


class PolicyDecision(Base):
    __tablename__ = "policy_decisions"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id"), index=True)
    proposal: Mapped[Json]
    proposal_hash: Mapped[Str]
    proposed_by: Mapped[Str]
    effect: Mapped[str] = mapped_column(String(10))
    code: Mapped[str] = mapped_column(String(40))
    reason: Mapped[str] = mapped_column(Text)
    trace: Mapped[Json] = mapped_column(default=list)
    policy_version: Mapped[int]
    created_at: Mapped[Ts]


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[Pk]
    action_id: Mapped[str] = mapped_column(ForeignKey("response_actions.id"), index=True)
    action_hash: Mapped[Str]
    actor: Mapped[Str]
    actor_role: Mapped[str] = mapped_column(String(20))
    decision: Mapped[str] = mapped_column(String(10))
    reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[Ts]
    expires_at: Mapped[Ts]


class Execution(Base):
    __tablename__ = "executions"
    id: Mapped[Pk]
    action_id: Mapped[str] = mapped_column(ForeignKey("response_actions.id"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True)
    attempt: Mapped[int] = mapped_column(default=1)
    actor: Mapped[Str]
    status: Mapped[str] = mapped_column(String(20))
    error: Mapped[str] = mapped_column(Text, default="")
    snapshot_id: Mapped[str | None] = mapped_column(ForeignKey("snapshots.id"))
    pre_state_hash: Mapped[str | None] = mapped_column(String(64))
    post_state_hash: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[Ts]
    finished_at: Mapped[TsNull]
    duration_ms: Mapped[float | None] = mapped_column(Float)


class Snapshot(Base):
    __tablename__ = "snapshots"
    id: Mapped[Pk]
    resource: Mapped[Str]
    state_hash: Mapped[Str]
    created_at: Mapped[Ts]


class VerificationCheck(Base):
    __tablename__ = "verification_checks"
    id: Mapped[Pk]
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    execution_id: Mapped[str | None] = mapped_column(ForeignKey("executions.id"), index=True)
    batch: Mapped[Str]
    phase: Mapped[str] = mapped_column(String(20))  # action | final | rollback | containment
    name: Mapped[Str]
    passed: Mapped[bool]
    expected: Mapped[str] = mapped_column(Text)
    observed: Mapped[str] = mapped_column(Text)
    created_at: Mapped[Ts]


class RollbackRecord(Base):
    __tablename__ = "rollback_records"
    id: Mapped[Pk]
    execution_id: Mapped[str] = mapped_column(ForeignKey("executions.id"), unique=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("snapshots.id"))
    requested_by: Mapped[Str]
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[Ts]
    finished_at: Mapped[TsNull]
