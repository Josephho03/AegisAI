"""Validated, deduplicated, normalized ingestion."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..models import Asset, Event, Identity
from ..util import DomainError, canonical, digest, new_id, redact, utcnow

EVENT_TYPES = Literal["auth", "file_access", "integrity", "acl_change", "artifact", "app_health", "posture", "inventory", "account_change", "network"]


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=80)
    source_event_id: str = Field(min_length=1, max_length=120)
    source_type: Literal["synthetic", "replay", "observed_lab", "observed_host", "observed_github"]
    timestamp: AwareDatetime
    asset_id: str = Field(max_length=64)
    identity_id: str | None = Field(default=None, max_length=64)
    event_type: EVENT_TYPES
    action: str = Field(pattern=r"^[a-z_]{1,40}$")
    outcome: Literal["success", "failure", "denied", "match", "mismatch"]
    lab_run_id: str | None = Field(default=None, max_length=64)
    schema_version: Literal[1] = 1
    fields: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def plausible_time(cls, value: datetime) -> datetime:
        now = utcnow()
        if value > now + timedelta(minutes=5) or value < now - timedelta(days=90):
            raise ValueError("timestamp must be within the last 90 days and not in the future")
        return value

    @field_validator("fields")
    @classmethod
    def small_fields(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(canonical(value)) > 16_000:
            raise ValueError("fields are too large (16 KB limit)")
        return value


def ingest(db: Session, workspace_id: str, items: list[EventIn]) -> tuple[list[Event], int]:
    """Insert new events and return them with the number of duplicates ignored."""
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.workspace_id == workspace_id))}
    identities = set(db.scalars(select(Identity.id).where(Identity.workspace_id == workspace_id)))
    fresh: list[str] = []
    rows: list[dict[str, Any]] = []
    for item in items:
        if item.asset_id not in assets:
            raise DomainError(422, "unknown_asset", f"Asset '{item.asset_id}' is not registered.")
        if item.identity_id and item.identity_id not in identities:
            raise DomainError(422, "unknown_identity", f"Identity '{item.identity_id}' is not registered.")
        rows.append({**item.model_dump(), "id": new_id("evt"), "workspace_id": workspace_id, "received_at": utcnow(),
                     "fields": redact(item.fields), "content_hash": digest(item.model_dump(mode="json"))})
    for start in range(0, len(rows), 500):
        fresh += db.scalars(insert(Event).values(rows[start:start + 500])
                            .on_conflict_do_nothing(constraint="event_source_unique").returning(Event.id))
    added = set(fresh)
    for row in (r for r in rows if r["id"] in added):
        asset = assets[row["asset_id"]]
        if asset.last_seen is None or row["timestamp"] > asset.last_seen:
            asset.last_seen = row["timestamp"]
    db.flush()
    events = list(db.scalars(select(Event).where(Event.id.in_(fresh)).order_by(Event.timestamp))) if fresh else []
    return events, len(items) - len(fresh)
