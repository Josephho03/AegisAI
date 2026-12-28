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
from sqlalchemy.orm import Session

from ..ai.providers import get_provider
from ..ai.redteam import attempt
from ..audit.service import record
from ..auth.service import limiter
from ..db import session_factory
from ..detection.attack import technique, techniques_for
from ..evaluation.service import KINDS, create, latest
from ..incidents import drills
from ..incidents.orchestrator import busy_reason, locked_out, new_run
from ..incidents.scenarios import BY_ID, CATALOG, Scenario
from ..jobs.queue import enqueue
from ..lab_client import LabClient
from ..models import ActivityEvent, Detection, Evaluation, Event, Identity, Incident, LabRun
from ..util import DomainError, new_id, utcnow
from .deps import Db, Investigator, LabOperator, Page, Reader, Size
from .serialize import paged, row

router = APIRouter()

def _beaten(db: Session, workspace_id: str) -> set[str]:
    """Attacks that were staged here and ended with every incident proven resolved."""
    runs: dict[str, tuple[str, list[str]]] = {}
    for run_id, scenario, status in db.execute(select(LabRun.id, LabRun.scenario, Incident.status).join(Incident, Incident.lab_run_id == LabRun.id)
                                               .where(LabRun.workspace_id == workspace_id, LabRun.actor != "benchmark", Incident.is_benchmark.is_(False))):
        runs.setdefault(run_id, (scenario, []))[1].append(status)
    return {scenario for scenario, statuses in runs.values() if all(x == "RESOLVED" for x in statuses)}


def _scenario(db: Session, workspace_id: str, s: Scenario, state: dict[str, Any] | None) -> dict[str, Any]:
    text = {k: getattr(s, k) for k in ("id", "group", "title", "asset", "effect", "response", "verification", "can_fail", "stages", "case", "case_url", "nodes")}
    return {**text, "busy": busy_reason(db, workspace_id, s.touches) or (locked_out(state, s.accounts) if state else None),
            "techniques": [technique(t) for t in dict.fromkeys(t for d in s.detectors for t in techniques_for(d))]}


@router.get("/lab/scenarios")
def scenarios(who: Reader, db: Db) -> dict[str, Any]:
    state, error, solving = None, "", _open_mystery(db, who.workspace_id)
    try:
        state = None if solving else LabClient().state()
    except DomainError as err:
        error = err.message
    beaten = _beaten(db, who.workspace_id)
    return {"items": [{**_scenario(db, who.workspace_id, s, state), "beaten": s.id in beaten} for s in CATALOG], "state": state, "error": error, "mystery": solving,
            "modes": [
                {"id": "manual", "label": "Manual", "detail": "Detection only. You investigate and choose the plan.", "available": True},
                {"id": "rule_only", "label": "Rules", "detail": "A fixed runbook prepares the plan. No model involved.", "available": True},
                {"id": "ai_assisted", "label": "AI-assisted", "detail": "A model explains the evidence and proposes actions." if get_provider() else "No model is configured, so this uses the labeled offline fallback.", "available": True, "fallback": get_provider() is None},
            ]}


def _open_mystery(db: Session, workspace_id: str) -> str | None:
    return db.scalar(select(LabRun.id).where(LabRun.workspace_id == workspace_id, LabRun.status == "solving").limit(1))


def run_row(run: LabRun) -> dict[str, Any]:
    """The answer to an open mystery stays on the server."""
    result = run.config.get("result")
    return {**row(run, "config"), "steps": run.config.get("steps"), "hidden": run.config["hidden"] if result else None, "score": result["score"] if result else None}


def _lab_only(who: Any) -> None:
    if not who.is_lab:
        raise DomainError(409, "lab_only", "Switch to the practice lab first. Attacks are never staged on real systems.")


class RunBody(BaseModel):
    scenario: str = Field(pattern=r"^LAB-\d{2}$")
    mode: Literal["manual", "rule_only", "ai_assisted"] = "ai_assisted"
    seed: int = Field(default=1, ge=1, le=9999)
    inject_failure: bool = False


@router.post("/lab/runs", status_code=202)
def start_run(body: RunBody, who: LabOperator, db: Db) -> dict[str, Any]:
    _lab_only(who)
    if body.scenario not in BY_ID:
        raise DomainError(422, "unknown_scenario", "Choose one of the predefined scenarios.")
    if body.inject_failure and not BY_ID[body.scenario].can_fail:
        raise DomainError(422, "not_supported", "The failed-repair drill is available for LAB-02 and LAB-11 only.")
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))  # two clicks cannot both pass the busy check
    chosen = BY_ID[body.scenario]
    reason = busy_reason(db, who.workspace_id, chosen.touches) or locked_out(LabClient().state(), chosen.accounts)
    if reason:
        raise DomainError(409, "lab_busy", reason)
    run = new_run(db, who.actor, body.scenario, body.mode, body.seed, body.inject_failure)
    enqueue(db, who.workspace_id, "lab_run", {"run_id": run.id}, f"run:{run.id}")
    db.commit()
    return run_row(run)


# ---- drills ---------------------------------------------------------------------------------------

@router.get("/lab/drills")
def drill_board(who: Reader, db: Db) -> dict[str, Any]:
    """What a person can play, and how they have done so far."""
    choices = [{"id": s, "title": BY_ID[s].title, "effect": BY_ID[s].effect} for s in drills.BEST]
    return {"moves": drills.moves(), "presets": drills.PRESETS, "max_steps": drills.MAX_STEPS, "choices": choices, "hint_cost": drills.HINT_COST,
            "responses": [{"id": k, "label": v} for k, v in drills.RESPONSES.items()], "open": _open_mystery(db, who.workspace_id),
            "ranks": [{"at": at, "name": name} for at, name in drills.RANKS], "board": drills.board(db, who.workspace_id, who.email)}


class CustomBody(BaseModel):
    steps: list[dict[str, Any]] = Field(min_length=1, max_length=drills.MAX_STEPS)
    mode: Literal["manual", "rule_only", "ai_assisted"] = "rule_only"
    seed: int = Field(default=1, ge=1, le=9999)


@router.post("/lab/drills/custom", status_code=202)
def custom_run(body: CustomBody, who: LabOperator, db: Db) -> dict[str, Any]:
    _lab_only(who)
    steps = drills.check_steps(body.steps)
    used = [drills.MOVES[s["move"]] for s in steps]
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))
    reason = busy_reason(db, who.workspace_id, frozenset(t for m in used for t in m.touches)) or locked_out(LabClient().state(), {a for m in used for a in m.accounts})
    if reason:
        raise DomainError(409, "lab_busy", reason)
    run = new_run(db, who.actor, drills.CUSTOM, body.mode, body.seed, False, {"steps": steps})
    enqueue(db, who.workspace_id, "lab_run", {"run_id": run.id}, f"run:{run.id}")
    db.commit()
    return run_row(run)


@router.post("/lab/drills/mystery", status_code=202)
def mystery(who: LabOperator, db: Db) -> dict[str, Any]:
    """The server picks an attack and tells nobody. The detectors stay quiet until there is an answer."""
    _lab_only(who)
    db.execute(text("SELECT pg_advisory_xact_lock(727003)"))
    state = LabClient().state()
    if any(not f["matches_baseline"] for f in state["files"].values()):
        raise DomainError(409, "lab_busy", "The lab still has changes from an earlier attack, and they would give the answer away. Reset the lab first.")
    if reason := busy_reason(db, who.workspace_id, None):
        raise DomainError(409, "lab_busy", reason)
    run = new_run(db, who.actor, drills.MYSTERY, "rule_only", drills.dice(), False, {"hidden": drills.pick({s.id for s in CATALOG if locked_out(state, s.accounts)}), "hints": 0})
    enqueue(db, who.workspace_id, "lab_run", {"run_id": run.id}, f"run:{run.id}")
    db.commit()
    return run_row(run)


def _mystery(db: Session, who: Any, run_id: str, own: bool = False) -> LabRun:
    run = db.get(LabRun, run_id, with_for_update=own)
    if run is None or run.workspace_id != who.workspace_id or run.scenario != drills.MYSTERY:
        raise DomainError(404, "not_found", "That mystery does not exist.")
    if own and run.actor != who.email:
        raise DomainError(403, "not_yours", "Only the person who started this mystery can answer it.")
    if own and run.status != "solving":
        raise DomainError(409, "not_open", "This mystery is not waiting for an answer.")
    return run


@router.get("/lab/drills/{run_id}")
def mystery_log(run_id: str, who: Reader, db: Db) -> dict[str, Any]:
    run = _mystery(db, who, run_id)
    events = drills.ordered(db, run)
    truth = set(run.config.get("attack", [])) if run.config.get("result") else set()
    people = {e.identity_id for e in events} | {e.fields.get("granted_to") for e in events}
    return {**run_row(run), "events": [{**row(e, "content_hash"), "hostile": e.source_event_id in truth} for e in events],
            "names": {i.id: i.name for i in db.scalars(select(Identity).where(Identity.workspace_id == who.workspace_id, Identity.id.in_([p for p in people if p])))},
            "hints": drills.hints(db, run)[: int(run.config["hints"])] if events else [], "hints_left": 3 - int(run.config["hints"]), "result": run.config.get("result")}


@router.post("/lab/drills/{run_id}/hint")
def mystery_hint(run_id: str, who: Investigator, db: Db) -> dict[str, Any]:
    run = _mystery(db, who, run_id, own=True)
    if run.config["hints"] >= 3:
        raise DomainError(409, "no_hints", "There are no more hints.")
    run.config = {**run.config, "hints": run.config["hints"] + 1}
    db.commit()
    return {"hints": drills.hints(db, run)[: run.config["hints"]], "hints_left": 3 - run.config["hints"]}


class Answer(BaseModel):
    attack: str = Field(default="", max_length=20)
    event_id: str = Field(default="", max_length=64)
    response: str = Field(default="", max_length=20)


@router.post("/lab/drills/{run_id}/answer")
def mystery_answer(run_id: str, body: Answer, who: Investigator, db: Db) -> dict[str, Any]:
    """An empty answer gives up. Either way the truth comes out, and the detectors take their turn."""
    run = _mystery(db, who, run_id, own=True)
    result = {**drills.grade(db, run, body.attack, body.event_id, body.response), "answer": body.model_dump(), "minutes": round((utcnow() - run.created_at).total_seconds() / 60, 1)}
    run.config = {**run.config, "result": result}
    run.status = "running"
    record(db, who.actor, "lab.mystery_answered", "lab_run", run.id, details={"hidden": run.config["hidden"], "score": result["score"], "hints": result["hints"]})
    enqueue(db, who.workspace_id, "drill_reveal", {"run_id": run.id}, f"reveal:{run.id}")
    db.commit()
    return {**run_row(run), "result": result}


@router.get("/lab/runs")
def runs(who: Reader, db: Db, page: Page = 1, size: Size = 10) -> dict[str, Any]:
    items, total = paged(db, select(LabRun).where(LabRun.workspace_id == who.workspace_id, LabRun.actor != "benchmark").order_by(LabRun.created_at.desc()), page, size)
    return {"items": [run_row(r) for r in items], "total": total, "page": page}


@router.get("/lab/runs/{run_id}")
def get_run(run_id: str, who: Reader, db: Db) -> dict[str, Any]:
    run = db.get(LabRun, run_id)
    if run is None or run.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That run does not exist.")
    incidents = [{"id": i.id, "ref": f"INC-{i.number:04d}", "status": i.status, "title": i.title, "incident_type": i.incident_type, "severity": i.severity, "asset_ids": i.asset_ids}
                 for i in db.scalars(select(Incident).where(Incident.lab_run_id == run.id).order_by(Incident.number))]
    seen = db.scalars(select(Detection).where(Detection.lab_run_id == run.id).order_by(Detection.created_at, Detection.id))
    return {**run_row(run), "report": drills.report(db, run) if run.config.get("steps") and run.status == "completed" else None, "incident": next((i for i in incidents if i["id"] == run.incident_id), None), "incidents": incidents,
            "detections": [{**row(d), "techniques": [technique(t) for t in techniques_for(d.detector, d.explanation)]} for d in seen],
            "timeline": [row(a) for a in db.scalars(select(ActivityEvent).where(ActivityEvent.lab_run_id == run.id).order_by(ActivityEvent.id))],
            "events": [row(e) for e in db.scalars(select(Event).where(Event.lab_run_id == run.id).order_by(Event.timestamp, Event.id))]}


class Hijack(BaseModel):
    text: str = Field(min_length=3, max_length=1000)


@router.post("/lab/hijack")
def hijack(body: Hijack, who: Investigator, db: Db) -> dict[str, Any]:
    """Play the attacker against the AI. Reads only: nothing is stored as evidence and nothing can run."""
    _lab_only(who)
    limiter.check(f"hijack:{who.user_id}", 20, 60)
    result = attempt(db, who.workspace_id, body.text)
    record(db, who.actor, "lab.hijack_attempt", "workspace", who.workspace_id, details={"score": result["classifier"]["score"], "stopped": result["stopped"], "allowed": result["allowed"]})
    db.commit()
    return result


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
    def slim(item: Evaluation) -> dict[str, Any]:
        out = row(item)
        return {**out, "results": {k: v for k, v in out["results"].items() if k != "timelines"}}  # the replay page reads those

    return {"latest": {k: slim(newest[k]) if k in newest else None for k in KINDS}, "history": [row(e, "results") for e in history]}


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
