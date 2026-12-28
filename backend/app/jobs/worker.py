from __future__ import annotations

import logging
import signal
import threading
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.providers import provider_for
from ..alerts import service as alerts
from ..audit.service import Actor, activity, verify_chain
from ..config import get_settings
from ..connectors import github
from ..db import session_factory
from ..hosts.service import notice_silence, refresh_health
from ..incidents import orchestrator
from ..models import Asset, Incident, Job, LabRun, Sensor, Workspace
from ..recovery.service import RETRYABLE, execute_action, rollback, verify_containment
from ..util import DomainError
from .queue import claim, enqueue, finish, keep_alive

log = logging.getLogger("aegis.worker")


def handle(db: Session, job: Job) -> None:
    p: dict[str, Any] = job.payload
    actor = Actor(p.get("actor", "worker"), p.get("role", "system"), job.workspace_id)
    if job.kind == "lab_run":
        run = db.get(LabRun, p["run_id"])
        if run and run.status != "completed":
            orchestrator.run_scenario(db, run, hand_over=run.mode == "ai_assisted" and provider_for(True) is not None)
    elif job.kind == "drill_reveal":
        run = db.get(LabRun, p["run_id"])
        if run:
            orchestrator.reveal(db, run)
    elif job.kind == "lab_reset":
        orchestrator.reset_lab(db, actor)
    elif job.kind == "explain":
        incident = db.get(Incident, p["incident_id"])
        if incident:
            orchestrator.explain(db, incident, actor)
    elif job.kind in ("investigate", "verify_containment"):
        incident = db.get(Incident, p["incident_id"])
        if incident and job.kind == "investigate":
            orchestrator.run_investigation(db, incident, actor)
        elif incident and incident.status == "PLAN_READY":
            verify_containment(db, incident)
    elif job.kind == "execute_action":
        execute_action(db, job.workspace_id, p["action_id"], actor.name)
    elif job.kind == "rollback":
        rollback(db, job.workspace_id, p["execution_id"], actor.name, p["reason"])
    elif job.kind == "confirm":
        from ..hosts.confirm import confirm
        incident = db.get(Incident, p["incident_id"])
        if incident:
            confirm(db, incident, actor, p["reason"])
    elif job.kind == "github_check":
        asset = db.get(Asset, p["asset_id"])
        if asset:
            try:
                orchestrator.process_live(db, job.workspace_id, github.check(db, asset))
            except DomainError as err:
                log.warning("GitHub check: %s", err.message)  # shown on the asset; the next round tries again
            db.commit()
    elif job.kind == "alert":
        alerts.send(db, job.workspace_id, db.get(Incident, p["incident_id"]) if p.get("incident_id") else None)
    elif job.kind == "evaluation":
        from ..evaluation.service import run_evaluation
        run_evaluation(db, p["evaluation_id"])
    else:
        raise DomainError(422, "unknown_job", "Unknown job kind")


def run_once(lane: str = "all") -> bool:
    factory = session_factory()
    with factory() as db:
        job = claim(db, lane)
    if job is None:
        return False
    error, retry = "", False
    with factory() as db:
        try:
            handle(db, job)
        except DomainError as err:
            db.rollback()
            error, retry = err.message, err.code in (*RETRYABLE, "alert_failed")
        except Exception as err:
            db.rollback()
            log.exception("job %s (%s) failed", job.id, job.kind)
            error, retry = f"Internal error ({type(err).__name__})", True
    with factory() as db:
        status = finish(db, job.id, error, retry)
        if status == "failed":
            orchestrator.on_dead_job(db, job.kind, job.payload, job.workspace_id, error)
    if status == "queued":
        time.sleep(min(2 ** job.attempts, 8) * 0.25)
    return True


def tick(db: Session) -> None:
    """Work that nobody has to ask for: repository checks, and noticing that a computer went quiet."""
    slot = int(time.time() // (max(5, get_settings().github_minutes) * 60))
    for asset in db.scalars(select(Asset).where(Asset.environment == "github")):
        enqueue(db, asset.workspace_id, "github_check", {"asset_id": asset.id}, f"github:{asset.id}:{slot}")
    for sensor in db.scalars(select(Sensor).where(Sensor.key_hash.is_not(None))):
        refresh_health(db, sensor)
        notice_silence(db, sensor)
    db.commit()


def check_history(db: Session) -> None:
    """Once an hour, prove that nobody edited the audit trail behind the program's back."""
    for workspace_id in db.scalars(select(Workspace.id)):
        found = verify_chain(db, workspace_id)
        if not found["intact"]:
            activity(db, workspace_id, "audit.broken", f"The audit trail was changed outside AegisAI. The first entry that no longer fits is number {found['first_broken_id']}", severity="critical")
    db.commit()


def _lane(lane: str, stopped: threading.Event) -> None:
    while not stopped.is_set():
        try:
            if not run_once(lane):
                stopped.wait(0.4)
        except Exception:  # database restart: keep trying, the queue is durable
            log.exception("%s lane error", lane)
            stopped.wait(2)


def _beat(stopped: threading.Event) -> None:
    while not stopped.wait(15):
        try:
            with session_factory()() as db:
                keep_alive(db)
        except Exception:
            log.exception("could not extend job leases")


def main() -> None:
    """Two lanes, so an approved repair never waits behind a language model that is still thinking."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    stopped = threading.Event()

    def stop(*_: object) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for work in (lambda: _lane("slow", stopped), lambda: _beat(stopped)):
        threading.Thread(target=work, daemon=True).start()  # a stop does not wait for a model; the job is retried
    log.info("worker ready")
    next_tick = next_check = 0.0
    while not stopped.is_set():
        try:
            if time.monotonic() > next_tick:
                next_tick = time.monotonic() + 30
                with session_factory()() as db:
                    tick(db)
            if time.monotonic() > next_check:
                next_check = time.monotonic() + 3600
                with session_factory()() as db:
                    check_history(db)
            if not run_once("fast"):
                time.sleep(0.4)
        except Exception:
            log.exception("worker loop error")
            time.sleep(2)


if __name__ == "__main__":
    main()
