from __future__ import annotations

import logging
import signal
import time
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import Actor
from ..db import session_factory
from ..incidents import orchestrator
from ..models import Incident, Job, LabRun
from ..recovery.service import RETRYABLE, execute_action, rollback, verify_containment
from ..util import DomainError
from .queue import claim, finish

log = logging.getLogger("aegis.worker")


def handle(db: Session, job: Job) -> None:
    p: dict[str, Any] = job.payload
    actor = Actor(p.get("actor", "worker"), p.get("role", "system"), job.workspace_id)
    if job.kind == "lab_run":
        run = db.get(LabRun, p["run_id"])
        if run and run.status != "completed":
            orchestrator.run_scenario(db, run)
    elif job.kind == "lab_reset":
        orchestrator.reset_lab(db, actor)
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
    elif job.kind == "evaluation":
        from ..evaluation.service import run_evaluation
        run_evaluation(db, p["evaluation_id"])
    else:
        raise DomainError(422, "unknown_job", "Unknown job kind")


def run_once() -> bool:
    factory = session_factory()
    with factory() as db:
        job = claim(db)
    if job is None:
        return False
    error, retry = "", False
    with factory() as db:
        try:
            handle(db, job)
        except DomainError as err:
            db.rollback()
            error, retry = err.message, err.code in RETRYABLE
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


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    running = True

    def stop(*_: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("worker ready")
    while running:
        try:
            if not run_once():
                time.sleep(0.4)
        except Exception:  # database restart: keep trying, the queue is durable
            log.exception("worker loop error")
            time.sleep(2)


if __name__ == "__main__":
    main()
