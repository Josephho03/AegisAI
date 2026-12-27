"""Durable Postgres job queue: SKIP LOCKED claims, leases, bounded retries."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Job
from ..util import new_id, utcnow


def enqueue(db: Session, workspace_id: str, kind: str, payload: dict[str, Any], dedupe_key: str) -> Job:
    """The same dedupe key always yields the same job, however often it is requested."""
    db.execute(insert(Job).values(
        id=new_id("job"), workspace_id=workspace_id, kind=kind, payload=payload, dedupe_key=dedupe_key,
        status="queued", attempts=0, max_attempts=3, error="", created_at=utcnow(),
    ).on_conflict_do_nothing(index_elements=["dedupe_key"]))
    return db.scalars(select(Job).where(Job.dedupe_key == dedupe_key)).one()


def claim(db: Session) -> Job | None:
    now = utcnow()
    job = db.scalar(
        select(Job).where(or_(Job.status == "queued", (Job.status == "running") & (Job.lease_until < now)))
        .order_by(Job.created_at).limit(1).with_for_update(skip_locked=True))
    if job is None:
        db.rollback()
        return None
    job.status, job.attempts = "running", job.attempts + 1
    # Evaluations are long; give them a lease that outlasts a run.
    seconds = get_settings().job_lease_seconds * (15 if job.kind == "evaluation" else 1)
    job.lease_until = now + timedelta(seconds=seconds)
    db.commit()
    return job


def finish(db: Session, job_id: str, error: str = "", retry: bool = False) -> str:
    job = db.get(Job, job_id, populate_existing=True)
    if job is None:
        return "missing"
    if error and retry and job.attempts < job.max_attempts:
        job.status, job.error, job.lease_until = "queued", error[:1000], None
    else:
        job.status, job.error, job.finished_at = "failed" if error else "done", error[:1000], utcnow()
    db.commit()
    return job.status
