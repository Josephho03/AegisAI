"""What a team adds to the built-in detection: its own rules, a watchlist and saved searches."""

from __future__ import annotations

from sqlalchemy import Boolean, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from ..db import Base
from .base import Pk, Str, Ts, Ws


class DetectionRule(Base):
    """A search plus a limit. It is data, never code: the search language is a fixed list of fields."""

    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("workspace_id", "number", name="rule_number_unique"),)
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    number: Mapped[int]
    name: Mapped[Str]
    query: Mapped[str] = mapped_column(Text)
    group_by: Mapped[str] = mapped_column(String(20))
    threshold: Mapped[int]
    window_minutes: Mapped[int]
    severity: Mapped[str] = mapped_column(String(20))
    technique: Mapped[str | None] = mapped_column(String(20))
    opens_incident: Mapped[bool] = mapped_column(Boolean)
    enabled: Mapped[bool] = mapped_column(Boolean)
    version: Mapped[int] = mapped_column(default=1)
    created_by: Mapped[Str]
    created_at: Mapped[Ts]
    updated_at: Mapped[Ts]


class Indicator(Base):
    """One address, account or file hash the team wants to hear about whenever it appears."""

    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("workspace_id", "kind", "value", name="indicator_unique"),)
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    kind: Mapped[str] = mapped_column(String(20))  # ip | account | sha256
    value: Mapped[Str]
    note: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[Str]
    created_at: Mapped[Ts]


class SavedHunt(Base):
    __tablename__ = "saved_hunts"
    id: Mapped[Pk]
    workspace_id: Mapped[Ws]
    name: Mapped[Str]
    query: Mapped[str] = mapped_column(Text)
    created_by: Mapped[Str]
    created_at: Mapped[Ts]
