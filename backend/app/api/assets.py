from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

from ..audit.service import record
from ..incidents.state import ACTIVE
from ..lab_client import LabClient
from ..models import Asset, Baseline, Event, Identity, Incident
from ..telemetry.service import EventIn
from ..util import DomainError, new_id, utcnow
from .deps import Admin, Db, Ingestor, Investigator, Page, Reader, Size
from .serialize import asset_names, incident_row, paged, row

router = APIRouter()
Criticality = Literal["low", "medium", "high", "critical"]


class AssetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: str | None = Field(default=None, min_length=1, max_length=100)
    criticality: Criticality | None = None
    tags: list[str] | None = Field(default=None, max_length=10)
    description: str | None = Field(default=None, max_length=1000)


class AssetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    asset_type: str = Field(min_length=1, max_length=60)
    owner: str = Field(min_length=1, max_length=100)
    criticality: Criticality = "medium"
    tags: list[str] = Field(default_factory=list, max_length=10)
    description: str = Field(default="", max_length=1000)


def _own(db: Any, who: Any, asset_id: str) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That asset does not exist.")
    return asset


@router.get("/assets")
def list_assets(who: Reader, db: Db, q: str = "", health: str = "", criticality: str = "", page: Page = 1, size: Size = 25) -> dict[str, Any]:
    stmt = select(Asset).where(Asset.workspace_id == who.workspace_id).order_by(Asset.name)
    if q:
        stmt = stmt.where(or_(Asset.name.icontains(q, autoescape=True), Asset.owner.icontains(q, autoescape=True), Asset.id.icontains(q, autoescape=True)))
    if health:
        stmt = stmt.where(Asset.health == health)
    if criticality:
        stmt = stmt.where(Asset.criticality == criticality)
    items, total = paged(db, stmt, page, size)
    active = list(db.scalars(select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.status.in_(ACTIVE))))
    return {"items": [{**row(a), "active_incidents": sum(a.id in i.asset_ids for i in active)} for a in items], "total": total, "page": page}


@router.post("/assets", status_code=201)
def create_asset(body: AssetIn, who: Admin, db: Db) -> dict[str, Any]:
    """Inventory only: an asset added here is `external` and no response action can target it."""
    asset = Asset(id=new_id("asset"), workspace_id=who.workspace_id, environment="external", health="unknown",
                  fixture_ids=[], created_at=utcnow(), **body.model_dump())
    db.add(asset)
    db.flush()
    record(db, who.actor, "asset.created", "asset", asset.id, details=body.model_dump())
    db.commit()
    return row(asset)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str, who: Reader, db: Db) -> dict[str, Any]:
    asset = _own(db, who, asset_id)
    events = list(db.scalars(select(Event).where(Event.asset_id == asset.id).order_by(Event.timestamp.desc()).limit(30)))
    incidents = db.scalars(select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.asset_ids.contains([asset.id]))
                           .order_by(Incident.created_at.desc()).limit(20))
    seen = {e.identity_id for e in events if e.identity_id}
    people = db.scalars(select(Identity).where(Identity.workspace_id == who.workspace_id)) if asset.id == "asset-identity" else \
        db.scalars(select(Identity).where(Identity.id.in_(seen)))
    names, live = asset_names(db, who.workspace_id), []
    # Only the lab keeps its files here. A real computer has its own list under /computers/{id}/files.
    baselines = list(db.scalars(select(Baseline).where(Baseline.asset_id == asset.id))) if asset.fixture_ids else []
    try:
        files = LabClient().state()["files"] if baselines else {}
        live = [{"fixture_id": b.fixture_id, "file": b.details["file"], "baseline_id": b.id, "version": b.version,
                 "approved_hash": b.content_hash, "live_hash": files[b.fixture_id]["hash"],
                 "matches": files[b.fixture_id]["hash"] == b.content_hash, "approved_by": b.approved_by} for b in baselines]
        lab_error = ""
    except DomainError as err:
        lab_error = err.message
    return {**row(asset), "events": [row(e) for e in events], "incidents": [incident_row(i, names) for i in incidents],
            "identities": [row(p) for p in people], "baselines": live, "lab_error": lab_error}


@router.patch("/assets/{asset_id}")
def patch_asset(asset_id: str, body: AssetPatch, who: Investigator, db: Db) -> dict[str, Any]:
    asset = _own(db, who, asset_id)
    changes = body.model_dump(exclude_none=True)
    before = {k: getattr(asset, k) for k in changes}
    for key, value in changes.items():
        setattr(asset, key, value)
    record(db, who.actor, "asset.updated", "asset", asset.id, details={"before": before, "after": changes})
    db.commit()
    return row(asset)


class Batch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=200)


@router.post("/events", status_code=202)
def post_events(body: Batch, who: Ingestor, db: Db) -> dict[str, Any]:
    from ..incidents.orchestrator import process_events
    if any(e.lab_run_id for e in body.events) or any(e.source_type.startswith("observed_") for e in body.events):
        raise DomainError(422, "reserved_provenance", "Only the lab, a sensor or the GitHub check may claim observed data.")
    added, duplicates, incidents = process_events(db, who.workspace_id, body.events, "manual")
    record(db, who.actor, "events.ingested", "workspace", who.workspace_id, details={"added": added, "duplicates": duplicates})
    db.commit()
    return {"added": added, "duplicates": duplicates, "incident_ids": [i.id for i in incidents]}


@router.get("/events")
def list_events(who: Reader, db: Db, asset_id: str = "", identity_id: str = "", event_type: str = "", outcome: str = "",
                page: Page = 1, size: Size = 50) -> dict[str, Any]:
    stmt = select(Event).where(Event.workspace_id == who.workspace_id).order_by(Event.timestamp.desc())
    for column, value in ((Event.asset_id, asset_id), (Event.identity_id, identity_id), (Event.event_type, event_type), (Event.outcome, outcome)):
        if value:
            stmt = stmt.where(column == value)
    items, total = paged(db, stmt, page, size)
    return {"items": [row(e) for e in items], "total": total, "page": page}
