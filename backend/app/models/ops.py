"""Knowledge, policy, jobs, activity, audit, lab runs and evaluation."""

from __future__ import annotations

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base
from .base import Json, Pk, Str, Ts, TsNull, Ws


class Runbook(Base):
    __tablename__ = "runbooks"
    id: Mapped[Pk]
    title: Mapped[Str]
    incident_type: Mapped[str] = mapped_column(String(40))
    scope: Mapped[str] = mapped_column(String(40), default="lab")
    active_version: Mapped[int]


class RunbookVersion(Base):
    __tablename__ = "runbook_versions"
    __table_args__ = (UniqueConstraint("runbook_id", "version", name="runbook_version_unique"),)
    id: Mapped[Pk]
    runbook_id: Mapped[str] = mapped_column(ForeignKey("runbooks.id"))
    version: Mapped[int]
    content: Mapped[str] = mapped_column(Text)
    content_hash: Mapped[Str]
    passages: Mapped[Json]
    source: Mapped[Str]
    created_at: Mapped[Ts]


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("workspace_id", "version", name="policy_version_unique"),)
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    version: Mapped[int]
    active: Mapped[bool] = mapped_column(Boolean)
    settings: Mapped[Json]
    changed_by: Mapped[Str]
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[Ts]


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (Index("ix_jobs_ready", "status", "created_at"),)
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    kind: Mapped[str] = mapped_column(String(40))
    payload: Mapped[Json]
    dedupe_key: Mapped[str] = mapped_column(String(160), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    attempts: Mapped[int] = mapped_column(default=0)
    max_attempts: Mapped[int] = mapped_column(default=3)
    lease_until: Mapped[TsNull]
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[Ts]
    finished_at: Mapped[TsNull]


class ActivityEvent(Base):
    __tablename__ = "activity_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    workspace_id: Mapped[Ws]
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(Text)
    incident_id: Mapped[str | None] = mapped_column(String(64), index=True)
    lab_run_id: Mapped[str | None] = mapped_column(String(64), index=True)
    data: Mapped[Json] = mapped_column(default=dict)
    at: Mapped[Ts]


class LabRun(Base):
    __tablename__ = "lab_runs"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    scenario: Mapped[str] = mapped_column(String(20))
    mode: Mapped[str] = mapped_column(String(20))
    seed: Mapped[int]
    inject_failure: Mapped[bool] = mapped_column(Boolean, default=False)
    config: Mapped[Json] = mapped_column(default=dict)  # drills: the hidden attack and the answer, or the steps a person chose
    status: Mapped[str] = mapped_column(String(20), default="queued")
    actor: Mapped[Str]
    before_hash: Mapped[str | None] = mapped_column(String(64))
    after_hash: Mapped[str | None] = mapped_column(String(64))
    incident_id: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[Ts]
    started_at: Mapped[TsNull]
    finished_at: Mapped[TsNull]


class ModelRecord(Base):
    __tablename__ = "models"
    id: Mapped[Pk]
    name: Mapped[Str]
    version: Mapped[Str]
    artifact_hash: Mapped[Str]
    config: Mapped[Json]
    manifest: Mapped[Json]
    created_at: Mapped[Ts]


class Evaluation(Base):
    __tablename__ = "evaluations"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    kind: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(20))
    config: Mapped[Json] = mapped_column(default=dict)
    results: Mapped[Json] = mapped_column(default=dict)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[Ts]
    finished_at: Mapped[TsNull]


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_ws_id", "workspace_id", "id"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    workspace_id: Mapped[Ws]
    at: Mapped[Ts]
    actor: Mapped[Str]
    role: Mapped[str] = mapped_column(String(20))
    action: Mapped[Str]
    entity_type: Mapped[str] = mapped_column(String(40))
    entity_id: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text, default="")
    correlation_id: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[Json] = mapped_column(default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
