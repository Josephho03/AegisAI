"""Identity, assets, telemetry and detections."""

from __future__ import annotations

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base
from .base import Json, Pk, Str, Ts, TsNull, Ws


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[Pk]
    name: Mapped[Str]
    is_lab: Mapped[bool] = mapped_column(Boolean, default=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[Pk]
    email: Mapped[str] = mapped_column(String(200), unique=True)
    name: Mapped[Str]
    password_hash: Mapped[Str]
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    guide_seen_at: Mapped[TsNull]
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_secret: Mapped[str | None] = mapped_column(String(255))  # encrypted; set but unused until totp_enabled_at is set
    totp_enabled_at: Mapped[TsNull]
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)  # a code works once
    recovery_hashes: Mapped[Json] = mapped_column(default=list)
    last_login_at: Mapped[TsNull]


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (CheckConstraint("role in ('viewer','analyst','responder','admin')", name="role_valid"),)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    role: Mapped[str] = mapped_column(String(20))


class AuthSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[Pk]
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id"))
    csrf_token: Mapped[Str]
    created_at: Mapped[Ts]
    expires_at: Mapped[Ts]
    last_used_at: Mapped[Ts]
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    client: Mapped[str] = mapped_column(String(200), default="")


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    name: Mapped[Str]
    asset_type: Mapped[Str]
    owner: Mapped[Str]
    environment: Mapped[str] = mapped_column(String(20), default="lab")
    criticality: Mapped[str] = mapped_column(String(20), default="medium")
    health: Mapped[str] = mapped_column(String(20), default="unknown")
    tags: Mapped[Json] = mapped_column(default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    fixture_ids: Mapped[Json] = mapped_column(default=list)
    posture: Mapped[Json] = mapped_column(default=dict)  # live repositories: last reading and the approved one
    last_seen: Mapped[TsNull]
    created_at: Mapped[Ts]


class Identity(Base):
    __tablename__ = "identities"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    name: Mapped[Str]
    status: Mapped[str] = mapped_column(String(20), default="active")
    kind: Mapped[str] = mapped_column(String(20), default="person")
    permissions: Mapped[Json] = mapped_column(default=list)


class Baseline(Base):
    """Known-good state: registered at lab setup, or approved by a person for a real computer.

    It is never learned from live state without that approval.
    """

    __tablename__ = "baselines"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"))
    fixture_id: Mapped[Str]
    content_hash: Mapped[Str]
    version: Mapped[int]
    approved_by: Mapped[Str]
    details: Mapped[Json] = mapped_column(default=dict)
    created_at: Mapped[Ts]


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("workspace_id", "source", "source_event_id", name="event_source_unique"),
        Index("ix_events_identity_time", "identity_id", "timestamp"),
        Index("ix_events_ws_time", "workspace_id", "timestamp"),
    )
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    source: Mapped[Str]
    source_event_id: Mapped[Str]
    source_type: Mapped[str] = mapped_column(String(20))
    schema_version: Mapped[int] = mapped_column(default=1)
    timestamp: Mapped[Ts]
    received_at: Mapped[Ts]
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    identity_id: Mapped[str | None] = mapped_column(ForeignKey("identities.id"))
    lab_run_id: Mapped[str | None] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(40))
    outcome: Mapped[str] = mapped_column(String(20))
    fields: Mapped[Json] = mapped_column(default=dict)
    content_hash: Mapped[Str]


class Detection(Base):
    __tablename__ = "detections"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    detector: Mapped[Str]
    detector_version: Mapped[Str]
    kind: Mapped[str] = mapped_column(String(20))  # rule | anomaly | classifier
    incident_type: Mapped[str | None] = mapped_column(String(40))
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"))
    identity_id: Mapped[str | None] = mapped_column(ForeignKey("identities.id"))
    lab_run_id: Mapped[str | None] = mapped_column(String(64), index=True)
    title: Mapped[Str]
    score: Mapped[float | None] = mapped_column(Float)
    threshold: Mapped[float | None] = mapped_column(Float)
    explanation: Mapped[Json] = mapped_column(default=dict)
    event_ids: Mapped[Json] = mapped_column(default=list)
    created_at: Mapped[Ts]
