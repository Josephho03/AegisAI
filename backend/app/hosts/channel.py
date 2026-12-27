"""Asks a real computer to inspect, restore or roll back one watched file, and waits for its answer.

It offers the same calls as LabClient, so execution, verification and rollback stay one code path.
Tasks live in their own short transactions: the sensor must see them while the worker is waiting.
"""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..db import session_factory
from ..lab_client import LabClient
from ..models import Baseline, HostFile, Sensor, SensorTask, Snapshot, Workspace
from ..util import DomainError, digest, new_id, utcnow
from .service import is_online

START_SECONDS = 25.0  # a task nobody picked up by then is withdrawn, so it can never run later
FINISH_SECONDS = 30.0
POLL = 0.15


def state_hash(file_id: str, sha256: str | None) -> str:
    return digest({"file": file_id, "sha256": sha256})


class HostChannel:
    def __init__(self, workspace_id: str) -> None:
        self.workspace_id = workspace_id

    def _file(self, db: Session, file_id: str) -> tuple[HostFile, Sensor]:
        row = db.execute(select(HostFile, Sensor).join(Sensor, Sensor.id == HostFile.sensor_id)
                         .where(HostFile.id == file_id, HostFile.workspace_id == self.workspace_id)).first()
        if row is None:
            raise DomainError(404, "not_found", "That file is no longer watched.")
        return row[0], row[1]

    def _ask(self, sensor_id: str, kind: str, payload: dict[str, Any], key: str) -> dict[str, Any]:
        with session_factory()() as db:
            task = db.scalar(select(SensorTask).where(SensorTask.idempotency_key == key))
            if task is None:
                sensor = db.get(Sensor, sensor_id)
                if sensor is None or not is_online(sensor):
                    raise DomainError(503, "sensor_offline", "That computer is not reporting right now. Start its sensor and try again.")
                task = SensorTask(id=new_id("tsk"), sensor_id=sensor_id, kind=kind, payload=payload, idempotency_key=key,
                                  status="queued", result={}, created_at=utcnow(), expires_at=utcnow() + timedelta(seconds=START_SECONDS))
                db.add(task)
                db.commit()
            task_id, until = task.id, task.expires_at
            while True:
                db.expire_all()
                now = db.get(SensorTask, task_id)
                assert now is not None
                if now.status == "done":
                    return dict(now.result)
                if now.status == "failed":
                    raise DomainError(409, "sensor_refused", str(now.result.get("error") or "The computer refused the task."))
                if now.status == "expired" or (utcnow() > until and db.execute(
                        update(SensorTask).where(SensorTask.id == task_id, SensorTask.status == "queued").values(status="expired")).rowcount):  # type: ignore[attr-defined]
                    db.commit()
                    raise DomainError(503, "sensor_offline", "That computer did not answer in time. Nothing was changed.")
                if utcnow() > until + timedelta(seconds=FINISH_SECONDS):
                    raise DomainError(504, "sensor_silent", "The computer accepted the task but never reported back. Check the file by hand.")
                db.rollback()
                time.sleep(POLL)

    def inspect(self, file_id: str) -> str | None:
        """Hash the file on disk right now. Never served from what was reported earlier."""
        with session_factory()() as db:
            f, sensor = self._file(db, file_id)
            path, sensor_id = f.path, sensor.id
        found = self._ask(sensor_id, "inspect", {"path": path}, new_id("look")).get("sha256")
        with session_factory()() as db:
            row = db.get(HostFile, file_id)
            if row and row.live_hash != found and found == row.approved_hash:
                row.live_hash, row.observed_at = found, utcnow()  # a change for the worse goes through ingestion instead
                db.commit()
        return found

    def resource(self, resource: str) -> dict[str, Any]:
        file_id = resource.split(":", 1)[1]
        sha = self.inspect(file_id)
        return {"resource": resource, "state": {"sha256": sha}, "state_hash": state_hash(file_id, sha)}

    def act(self, action: str, target: str, params: dict[str, Any], expected: str, key: str) -> dict[str, Any]:
        if action != "HOST_RESTORE_FILE":
            raise DomainError(422, "unknown_action", "A real computer accepts only file restores.")
        with session_factory()() as db:
            f, sensor = self._file(db, target)
            base = db.get(Baseline, params["baseline_id"])
            if base is None or base.fixture_id != f.id or f.baseline_id != base.id:
                raise DomainError(409, "baseline_changed", "The approved version changed. Make a new plan.")
            path, sensor_id, wanted = f.path, sensor.id, base.content_hash
            started = db.scalar(select(SensorTask).where(SensorTask.idempotency_key == key))
        if started is None:
            now = self.inspect(target)
            if state_hash(target, now) != expected:
                raise DomainError(409, "stale_state", "The file changed after the preview. Review it again.")
        else:
            now = started.payload["expected_sha256"]
        snapshot_id = f"snap-{digest(key)[:24]}"
        result = self._ask(sensor_id, "restore", {"path": path, "sha256": wanted, "expected_sha256": now, "snapshot_id": snapshot_id, "key": key}, key)
        return {"snapshot_id": snapshot_id, "resource": f"hostfile:{target}", "pre_state_hash": state_hash(target, result["before"]),
                "post_state_hash": state_hash(target, result["after"]), "replayed": started is not None or result.get("replayed", False)}

    def rollback(self, snapshot_id: str, key: str) -> dict[str, Any]:
        with session_factory()() as db:
            snapshot = db.get(Snapshot, snapshot_id)
            if snapshot is None:
                raise DomainError(404, "not_found", "That snapshot does not exist.")
            resource = snapshot.resource
            _, sensor = self._file(db, resource.split(":", 1)[1])
            sensor_id = sensor.id
        self._ask(sensor_id, "rollback", {"snapshot_id": snapshot_id, "key": key}, key)
        return {"resource": resource}


def is_lab(db: Session, workspace_id: str) -> bool:
    ws = db.get(Workspace, workspace_id)
    return ws is None or ws.is_lab


def channel_for(db: Session, workspace_id: str) -> Any:
    return LabClient() if is_lab(db, workspace_id) else HostChannel(workspace_id)
