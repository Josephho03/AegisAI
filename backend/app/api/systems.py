"""Connecting and reviewing real computers and repositories."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from ..audit.service import record
from ..config import get_settings
from ..connectors import github
from ..hosts import inventory
from ..hosts import service as hosts
from ..incidents.orchestrator import process_live
from ..models import Asset, Baseline, HostFile, Sensor
from ..util import DomainError
from .deps import Db, Page, Reader, Responder, Size
from .serialize import paged

router = APIRouter()


def _live(who: Any) -> None:
    if who.is_lab:
        raise DomainError(409, "live_only", "Switch to My systems first. Real systems are kept apart from the lab.")


def _sensor(db: Any, who: Any, sensor_id: str) -> Sensor:
    sensor = db.get(Sensor, sensor_id)
    if sensor is None or sensor.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That computer is not connected here.")
    return sensor


def _repo(db: Any, who: Any, asset_id: str) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != who.workspace_id or asset.environment != "github":
        raise DomainError(404, "not_found", "That repository is not watched here.")
    return asset


def _repo_view(a: Asset) -> dict[str, Any]:
    p = a.posture
    return {"asset_id": a.id, "name": a.name, "health": a.health, "checked_at": p.get("checked_at"), "error": p.get("error", ""),
            "approved": bool(p.get("approved")), "findings": github.assess(p.get("live") or {}),
            "drift": github.drift(p["approved"], p["live"]) if p.get("approved") else []}


@router.get("/systems")
def systems(who: Reader, db: Db) -> dict[str, Any]:
    sensors = db.scalars(select(Sensor).where(Sensor.workspace_id == who.workspace_id).order_by(Sensor.created_at))
    repos = db.scalars(select(Asset).where(Asset.workspace_id == who.workspace_id, Asset.environment == "github").order_by(Asset.created_at))
    return {"computers": [hosts.view(db, s) for s in sensors], "repositories": [_repo_view(a) for a in repos],
            "github_token": bool(get_settings().github_token)}


class ComputerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)


@router.post("/computers", status_code=201)
def add_computer(body: ComputerIn, who: Responder, db: Db) -> dict[str, Any]:
    _live(who)
    sensor, code = hosts.add_computer(db, who.actor, body.name.strip(), who.name)
    db.commit()
    return {**hosts.view(db, sensor), "code": code, "code_minutes": int(hosts.ENROLL_TTL.total_seconds() // 60)}


@router.post("/computers/{sensor_id}/code", status_code=201)
def new_code(sensor_id: str, who: Responder, db: Db) -> dict[str, Any]:
    code = hosts.renew_code(db, who.actor, _sensor(db, who, sensor_id))
    db.commit()
    return {"code": code, "code_minutes": int(hosts.ENROLL_TTL.total_seconds() // 60)}


@router.post("/computers/{sensor_id}/disconnect")
def disconnect(sensor_id: str, who: Responder, db: Db) -> dict[str, Any]:
    sensor = _sensor(db, who, sensor_id)
    sensor.revoked, sensor.key_hash, sensor.enroll_hash = True, None, None
    record(db, who.actor, "sensor.revoked", "sensor", sensor.id)
    hosts.refresh_health(db, sensor)
    db.commit()
    return hosts.view(db, sensor)


@router.get("/computers/{sensor_id}/files")
def files(sensor_id: str, who: Reader, db: Db, show: str = "", q: str = "", page: Page = 1, size: Size = 25) -> dict[str, Any]:
    sensor = _sensor(db, who, sensor_id)
    stmt = select(HostFile).where(HostFile.sensor_id == sensor.id).order_by(HostFile.path)
    if show == "changed":
        stmt = stmt.where(HostFile.baseline_id.is_not(None), HostFile.live_hash.is_distinct_from(HostFile.approved_hash))
    elif show == "new":
        stmt = stmt.where(HostFile.baseline_id.is_(None))
    if q:
        stmt = stmt.where(HostFile.path.icontains(q, autoescape=True))
    items, total = paged(db, stmt, page, size)
    out = []
    for f in items:
        base = db.get(Baseline, f.baseline_id) if f.baseline_id else None
        state = "new" if base is None else "deleted" if f.live_hash is None else "approved" if f.live_hash == f.approved_hash else "changed"
        out.append({"id": f.id, "path": f.path, "size": f.size, "state": state, "live_hash": f.live_hash, "approved_hash": f.approved_hash,
                    "version": base.version if base else None, "approved_by": base.approved_by if base else None, "observed_at": f.observed_at.isoformat()})
    return {"items": out, "total": total, "page": page, "computer": hosts.view(db, sensor)}


class ApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=1000)
    files: dict[str, str | None] | None = Field(default=None, max_length=200, description="File id to the hash that was reviewed. Leave out for all files.")


@router.post("/computers/{sensor_id}/approve")
def approve(sensor_id: str, body: ApproveBody, who: Responder, db: Db) -> dict[str, int]:
    sensor = _sensor(db, who, sensor_id)
    count = hosts.approve_files(db, who.actor, sensor, list(body.files) if body.files is not None else None, body.reason, body.files)
    db.commit()
    return {"approved": count}


@router.get("/computers/{sensor_id}/inventory")
def get_inventory(sensor_id: str, who: Reader, db: Db) -> dict[str, Any]:
    return inventory.view(_sensor(db, who, sensor_id))


class Reason(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/computers/{sensor_id}/inventory/approve")
def approve_inventory(sensor_id: str, body: Reason, who: Responder, db: Db) -> dict[str, Any]:
    sensor = _sensor(db, who, sensor_id)
    inventory.approve(db, who.actor, sensor, body.reason)
    hosts.refresh_health(db, sensor)
    db.commit()
    return inventory.view(sensor)


class RepoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo: str = Field(min_length=3, max_length=150)


@router.post("/repositories", status_code=201)
def add_repo(body: RepoIn, who: Responder, db: Db) -> dict[str, Any]:
    _live(who)
    repo = body.repo.strip().removeprefix("https://github.com/").removesuffix(".git").strip("/")
    if db.scalar(select(Asset.id).where(Asset.workspace_id == who.workspace_id, Asset.environment == "github", Asset.name.ilike(repo.replace("_", r"\_")))):
        raise DomainError(409, "already_added", "That repository is already watched.")
    asset = github.add_repo(db, who.actor, repo)
    db.commit()
    return _repo_view(asset)


@router.post("/repositories/{asset_id}/check")
def check_repo(asset_id: str, who: Responder, db: Db) -> dict[str, Any]:
    asset = _repo(db, who, asset_id)
    try:
        process_live(db, who.workspace_id, github.check(db, asset))
    finally:
        db.commit()  # a failed reading is saved too, so the page can say so
    return _repo_view(asset)


@router.post("/repositories/{asset_id}/approve")
def approve_repo(asset_id: str, body: ApproveBody, who: Responder, db: Db) -> dict[str, Any]:
    asset = _repo(db, who, asset_id)
    github.approve(db, who.actor, asset, body.reason)
    db.commit()
    return _repo_view(asset)
