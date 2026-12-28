"""Real computers: the sensor that reports from one, the files it watches and the tasks it may run."""

from __future__ import annotations

from typing import Any

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base
from .base import Json, Pk, Str, Ts, TsNull, Ws


class Sensor(Base):
    __tablename__ = "sensors"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), unique=True)
    enroll_hash: Mapped[str | None] = mapped_column(String(64), unique=True)  # one use, then cleared
    enroll_expires_at: Mapped[TsNull]
    key_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    platform: Mapped[str] = mapped_column(String(40), default="")
    version: Mapped[str] = mapped_column(String(20), default="")
    folders: Mapped[Json] = mapped_column(default=list)
    # The computer's owner turns this on in the sensor's own command line. The server cannot.
    allow_restore: Mapped[bool] = mapped_column(Boolean, default=False)
    sources: Mapped[Json] = mapped_column(default=dict)
    last_seen: Mapped[TsNull]
    stopped_at: Mapped[TsNull]  # it said goodbye: its owner stopped it
    silent_since: Mapped[TsNull]  # it stopped answering without a word
    autostart: Mapped[bool] = mapped_column(Boolean, default=False)
    scanned_at: Mapped[TsNull]
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    inventory: Mapped[Json] = mapped_column(default=dict)  # accounts, open ports and startup items seen last
    inventory_at: Mapped[TsNull]
    approved_inventory: Mapped[Any | None] = mapped_column(JSONB(none_as_null=True))
    created_by: Mapped[Str]
    created_at: Mapped[Ts]


class HostFile(Base):
    """What the sensor last saw, next to what a person approved. File contents never come here."""

    __tablename__ = "host_files"
    __table_args__ = (UniqueConstraint("sensor_id", "path", name="host_file_path_unique"),)
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"), index=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id"), index=True)
    path: Mapped[str] = mapped_column(Text)
    live_hash: Mapped[str | None] = mapped_column(String(64))  # None: the file is gone
    size: Mapped[int] = mapped_column(Integer, default=0)
    restorable: Mapped[bool] = mapped_column(Boolean, default=False)
    baseline_id: Mapped[str | None] = mapped_column(ForeignKey("baselines.id"))
    approved_hash: Mapped[str | None] = mapped_column(String(64))
    observed_at: Mapped[Ts]


class SensorTask(Base):
    """The only things a sensor will do when asked: inspect, restore or roll back one watched file."""

    __tablename__ = "sensor_tasks"
    __table_args__ = (Index("ix_sensor_tasks_queue", "sensor_id", "status"),)
    id: Mapped[Pk]
    sensor_id: Mapped[str] = mapped_column(ForeignKey("sensors.id"))
    kind: Mapped[str] = mapped_column(String(20))
    payload: Mapped[Json] = mapped_column(default=dict)
    idempotency_key: Mapped[Str] = mapped_column(unique=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued | claimed | done | failed | expired
    result: Mapped[Json] = mapped_column(default=dict)
    created_at: Mapped[Ts]
    expires_at: Mapped[Ts]
    finished_at: Mapped[TsNull]
