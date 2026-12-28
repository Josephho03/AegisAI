"""The only endpoints a sensor can reach. It signs in with its own key, never with a user's session."""

from __future__ import annotations

import time
from typing import Annotated, Any

import anyio
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth.service import limiter
from ..db import session_factory
from ..hosts import inventory
from ..hosts import service as hosts
from ..incidents.orchestrator import process_live
from ..models import Sensor, SensorTask
from ..util import DomainError, utcnow
from .deps import Db

router = APIRouter(prefix="/sensor")


def _find(db: Session, authorization: str) -> Sensor:
    key = authorization.removeprefix("Bearer ")
    sensor = db.scalar(select(Sensor).where(Sensor.key_hash == hosts.token_hash(key))) if key else None
    if sensor is None or sensor.revoked:
        raise DomainError(401, "unknown_sensor", "AegisAI does not accept this sensor's key any more. Connect the computer again under My systems.")
    return sensor


def _sensor(db: Db, authorization: Annotated[str, Header()] = "") -> Sensor:
    sensor = _find(db, authorization)
    limiter.check(f"sensor:{sensor.id}", 1200, 60)
    sensor.last_seen = utcnow()
    return sensor


Caller = Annotated[Sensor, Depends(_sensor)]


class EnrollBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=10, max_length=60)
    platform: str = Field(max_length=40)
    version: str = Field(max_length=20)


@router.post("/enroll")
def enroll(body: EnrollBody, request: Request, db: Db) -> dict[str, str]:
    limiter.check(f"enroll:{request.client.host if request.client else ''}", 10, 60)
    key = hosts.enroll(db, body.code, body.platform, body.version)
    db.commit()
    return {"key": key}


@router.post("/heartbeat")
def heartbeat(body: hosts.Heartbeat, sensor: Caller, db: Db) -> dict[str, bool]:
    hosts.heartbeat(db, sensor, body)
    db.commit()
    return {"ok": True}


@router.post("/goodbye")
def goodbye(sensor: Caller, db: Db) -> dict[str, bool]:
    hosts.goodbye(db, sensor)
    db.commit()
    return {"ok": True}


class SignIns(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[hosts.SignIn] = Field(max_length=200)


@router.post("/signins")
def signins(body: SignIns, sensor: Caller, db: Db) -> dict[str, int]:
    added = process_live(db, sensor.workspace_id, hosts.signin_events(db, sensor, body.items))
    db.commit()
    return {"added": added}


class Files(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[hosts.FileReport] = Field(max_length=200)
    first: bool
    last: bool
    truncated: bool


@router.post("/files")
def files(body: Files, sensor: Caller, db: Db) -> dict[str, Any]:
    process_live(db, sensor.workspace_id, hosts.file_events(db, sensor, body.items, body.first, body.last, body.truncated))
    db.commit()
    return {"approved": hosts.approved_hashes(db, sensor)}


@router.post("/inventory")
def report_inventory(body: inventory.Inventory, sensor: Caller, db: Db) -> dict[str, bool]:
    events = inventory.report(db, sensor, body)
    if events:
        process_live(db, sensor.workspace_id, events)
    hosts.refresh_health(db, sensor)
    db.commit()
    return {"ok": True}


def _claim(authorization: str) -> list[dict[str, Any]]:
    with session_factory()() as db:
        sensor = _find(db, authorization)
        sensor.last_seen = utcnow()
        task = db.scalar(select(SensorTask).where(SensorTask.sensor_id == sensor.id, SensorTask.status == "queued", SensorTask.expires_at > utcnow())
                         .order_by(SensorTask.created_at).limit(1).with_for_update(skip_locked=True))
        if task:
            task.status = "claimed"
        db.commit()
        return [{"id": task.id, "kind": task.kind, "payload": task.payload}] if task else []


@router.get("/tasks")
async def tasks(request: Request, authorization: Annotated[str, Header()] = "", wait: Annotated[int, Query(ge=0, le=25)] = 0) -> dict[str, Any]:
    """Long poll, so an approved action starts within a moment without opening a port on the computer."""
    until = time.monotonic() + wait
    while True:
        found = await run_in_threadpool(_claim, authorization)
        if found or time.monotonic() >= until or await request.is_disconnected():
            return {"tasks": found}
        await anyio.sleep(0.4)


class TaskResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ok: bool
    result: dict[str, str | bool | None] = Field(max_length=6)


@router.post("/tasks/{task_id}")
def finish(task_id: str, body: TaskResult, sensor: Caller, db: Db) -> dict[str, bool]:
    task = db.get(SensorTask, task_id, with_for_update=True)
    if task is None or task.sensor_id != sensor.id or task.status != "claimed":
        raise DomainError(409, "not_claimed", "That task is not waiting for a result.")
    task.status, task.result, task.finished_at = "done" if body.ok else "failed", body.result, utcnow()
    db.commit()
    return {"ok": True}
