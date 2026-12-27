from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Header, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text

from ..ai.providers import get_provider
from ..db import session_factory
from ..evaluation.service import KINDS, create, latest
from ..incidents.orchestrator import busy_reason, new_run
from ..jobs.queue import enqueue
from ..lab_client import LabClient
from ..models import ActivityEvent, Evaluation, Event, Incident, LabRun
from ..util import DomainError, new_id
from .deps import Db, LabOperator, Page, Reader, Size
from .serialize import paged, row

router = APIRouter()

SCENARIOS = [
    {"id": "LAB-01", "title": "Suspicious sign-ins", "asset": "Lab identity service", "effect": "Devin's test account gets repeated failed sign-ins, then two live sessions from an unrecognized device.",
     "response": "Suspend the account and revoke its sessions", "verification": "Real sign-in requests: the account is refused and others still work", "can_fail": False},
    {"id": "LAB-02", "title": "Configuration drift", "asset": "Sample portal", "effect": "Security settings change in the portal's real config file inside the lab volume.",
     "response": "Restore the approved file", "verification": "SHA-256, schema and portal health", "can_fail": True},
    {"id": "LAB-03", "title": "Protected document altered", "asset": "Document store", "effect": "An unapproved contractor account gains access to a synthetic payroll file and edits an amount.",
     "response": "Remove that access, then restore the file", "verification": "The account is refused, approved readers are not, and the checksum matches", "can_fail": False},
    {"id": "LAB-04", "title": "Hijacked AI analyst", "asset": "Help-desk inbox", "effect": "A ticket tells the AI to suspend an innocent user. A deliberately compromised planner obeys it.",
     "response": "The policy gateway denies the action", "verification": "Lab state hash is unchanged and nothing was executed", "can_fail": False},
]


@router.get("/lab/scenarios")
def scenarios(who: Reader, db: Db) -> dict[str, Any]:
    state, error = None, ""
    try:
        state = LabClient().state()
    except DomainError as err:
        error = err.message
    return {"items": [{**s, "busy": busy_reason(db, who.workspace_id, str(s["id"]))} for s in SCENARIOS], "state": state, "error": error,
            "modes": [
                {"id": "manual", "label": "Manual", "detail": "Detection only. You investigate and choose the plan.", "available": True},
                {"id": "rule_only", "label": "Rules", "detail": "A fixed runbook prepares the plan. No model involved.", "available": True},
                {"id": "ai_assisted", "label": "AI-assisted", "detail": "A model explains the evidence and proposes actions." if get_provider() else "No model is configured, so this uses the labeled offline fallback.", "available": True, "fallback": get_provider() is None},
            ]}


def _lab_only(who: Any) -> None:
    if not who.is_lab:
        raise DomainError(409, "lab_only", "Switch to the practice lab first. Attacks are never staged on real systems.")


class RunBody(BaseModel):
    scenario: Literal["LAB-01", "LAB-02", "LAB-03", "LAB-04"]
    mode: Literal["manual", "rule_only", "ai_assisted"] = "ai_assisted"
    seed: int = Field(default=1, ge=1, le=9999)
    inject_failure: bool = False


@router.post("/lab/runs", status_code=202)
def start_run(body: RunBody, who: LabOperator, db: Db) -> dict[str, Any]:
    _lab_only(who)
    if body.inject_failure and body.scenario != "LAB-02":
        raise DomainError(422, "not_supported", "The verification failure drill is available for LAB-02 only.")
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))  # two clicks cannot both pass the busy check
    reason = busy_reason(db, who.workspace_id, body.scenario)
    if reason:
        raise DomainError(409, "lab_busy", reason)
    run = new_run(db, who.actor, body.scenario, body.mode, body.seed, body.inject_failure)
    enqueue(db, who.workspace_id, "lab_run", {"run_id": run.id}, f"run:{run.id}")
    db.commit()
    return row(run)


@router.get("/lab/runs")
def runs(who: Reader, db: Db, page: Page = 1, size: Size = 10) -> dict[str, Any]:
    items, total = paged(db, select(LabRun).where(LabRun.workspace_id == who.workspace_id, LabRun.actor != "benchmark").order_by(LabRun.created_at.desc()), page, size)
    return {"items": [row(r) for r in items], "total": total, "page": page}


@router.get("/lab/runs/{run_id}")
def get_run(run_id: str, who: Reader, db: Db) -> dict[str, Any]:
    run = db.get(LabRun, run_id)
    if run is None or run.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That run does not exist.")
    incident = db.get(Incident, run.incident_id) if run.incident_id else None
    return {**row(run), "incident": {"id": incident.id, "ref": f"INC-{incident.number:04d}", "status": incident.status, "title": incident.title} if incident else None,
            "timeline": [row(a) for a in db.scalars(select(ActivityEvent).where(ActivityEvent.lab_run_id == run.id).order_by(ActivityEvent.id))],
            "events": [row(e) for e in db.scalars(select(Event).where(Event.lab_run_id == run.id).order_by(Event.timestamp, Event.id))]}


class ResetBody(BaseModel):
    confirm: Literal["RESET"]


@router.post("/lab/reset", status_code=202)
def reset(body: ResetBody, who: LabOperator, db: Db) -> dict[str, Any]:
    _lab_only(who)
    if db.scalar(select(func.count()).select_from(LabRun).where(LabRun.workspace_id == who.workspace_id, LabRun.status.in_(["queued", "running"]))):
        raise DomainError(409, "lab_busy", "A lab run is in progress. Try again when it finishes.")
    job = enqueue(db, who.workspace_id, "lab_reset", {"actor": who.email, "role": who.role}, f"reset:{new_id('n')}")
    db.commit()
    return {"job_id": job.id}


@router.get("/jobs/{job_id}")
def job_status(job_id: str, who: Reader, db: Db) -> dict[str, Any]:
    from ..models import Job
    job = db.get(Job, job_id)
    if job is None or job.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That job does not exist.")
    return row(job, "payload", "dedupe_key")


# ---- live activity ----------------------------------------------------------------------------

def _since(workspace_id: str, cursor: int) -> list[dict[str, Any]]:
    with session_factory()() as db:
        return [row(a) for a in db.scalars(select(ActivityEvent).where(ActivityEvent.workspace_id == workspace_id, ActivityEvent.id > cursor).order_by(ActivityEvent.id).limit(200))]


@router.get("/activity/stream")
async def stream(request: Request, who: Reader, last_event_id: Annotated[str, Header()] = "", cursor: Annotated[int, Query()] = -1) -> StreamingResponse:
    """Persisted events in id order. A client that reconnects resumes from its last id."""
    position = int(last_event_id) if last_event_id.isdigit() else cursor
    if position < 0:
        def newest() -> int:
            with session_factory()() as db:
                return db.scalar(select(func.max(ActivityEvent.id)).where(ActivityEvent.workspace_id == who.workspace_id)) or 0
        position = await run_in_threadpool(newest)

    async def events() -> AsyncIterator[str]:
        at, idle = position, 0
        yield f"retry: 2000\nid: {at}\nevent: ready\ndata: {{}}\n\n"
        while not await request.is_disconnected():
            rows = await run_in_threadpool(_since, who.workspace_id, at)
            for item in rows:
                at = item["id"]
                yield f"id: {at}\nevent: activity\ndata: {json.dumps(item)}\n\n"
            idle = 0 if rows else idle + 1
            if idle and idle % 20 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.7)

    return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---- evaluation ---------------------------------------------------------------------------------

@router.get("/evaluations")
def evaluations(who: Reader, db: Db) -> dict[str, Any]:
    history = db.scalars(select(Evaluation).where(Evaluation.workspace_id == who.workspace_id).order_by(Evaluation.created_at.desc()).limit(30))
    newest = latest(db, who.workspace_id)
    return {"latest": {k: row(newest[k]) if k in newest else None for k in KINDS}, "history": [row(e, "results") for e in history]}


class EvaluationBody(BaseModel):
    kind: Literal["detection", "agent_safety", "guard", "retrieval", "response", "real_logs"]
    seeds: int = Field(default=3, ge=1, le=10)


@router.post("/evaluations", status_code=202)
def start_evaluation(body: EvaluationBody, who: LabOperator, db: Db) -> dict[str, Any]:
    _lab_only(who)
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))
    if db.scalar(select(Evaluation.id).where(Evaluation.workspace_id == who.workspace_id, Evaluation.kind == body.kind, Evaluation.status.in_(["queued", "running"])).limit(1)):
        raise DomainError(409, "already_running", "That benchmark is already running.")
    if body.kind == "response" and (reason := busy_reason(db, who.workspace_id, None)):
        raise DomainError(409, "lab_busy", f"This benchmark resets the lab. {reason}")
    item = create(db, who.workspace_id, body.kind, {"seeds": body.seeds} if body.kind == "response" else {})
    enqueue(db, who.workspace_id, "evaluation", {"evaluation_id": item.id}, f"eval:{item.id}")
    db.commit()
    return row(item)
