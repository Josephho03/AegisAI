from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, text

from ..ai.providers import provider_for
from ..ai.providers import status as ai_status
from ..alerts import service as alerts
from ..audit.service import Actor, record
from ..auth.service import COOKIE, change_password, hash_token, limiter, login, logout, memberships
from ..config import get_settings
from ..detection import anomaly
from ..jobs.queue import SLOW, enqueue
from ..lab_client import LabClient
from ..models import AuthSession, Job, ModelRecord, User
from ..util import DomainError, new_id, plural, utcnow
from .deps import Admin, Db, Reader, SignedIn
from .serialize import row

router = APIRouter()


class LoginBody(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)
    code: str = Field(default="", max_length=20)


@router.get("/public")
def public() -> dict[str, Any]:
    cfg = get_settings()
    return {"demo_mode": cfg.demo_mode,
            "demo_accounts": [f"{r}@aegis.local" for r in ("viewer", "analyst", "responder", "admin")] if cfg.demo_mode else []}


@router.post("/auth/login")
def sign_in(body: LoginBody, request: Request, response: Response, db: Db) -> dict[str, Any]:
    client = request.client.host if request.client else "unknown"
    limiter.check(f"login:{client}", 20, 60)
    limiter.check(f"login:{body.email.lower()}", 8, 60)
    try:
        token, user = login(db, body.email, body.password, body.code, request.headers.get("user-agent", ""))
    except DomainError as err:
        db.rollback()
        if err.code in ("invalid_login", "second_factor_wrong"):
            # Recorded the same way for unknown addresses, so the answer takes equally long and says nothing.
            known = db.scalar(select(User.id).where(User.email == body.email.strip().lower()))
            record(db, Actor("sign-in page", "system", "ws-live"), "auth.login_failed", "user", known or "unknown", "failure", err.code)
            db.commit()
        raise
    db.flush()
    here = db.get_one(AuthSession, hash_token(token)).workspace_id
    role = next(r for w, r in memberships(db, user.id) if w.id == here)
    record(db, Actor(user.email, role, here), "auth.login", "user", user.id)
    db.commit()
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=get_settings().secure_cookies,
                        max_age=get_settings().session_hours * 3600, path="/")
    return {"ok": True}


@router.post("/auth/logout")
def sign_out(who: SignedIn, response: Response, db: Db) -> dict[str, Any]:
    logout(db, who)
    record(db, who.actor, "auth.logout", "user", who.user_id)
    db.commit()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(who: SignedIn, db: Db) -> dict[str, Any]:
    mine = [{"id": w.id, "name": w.name, "is_lab": w.is_lab} for w, _ in memberships(db, who.user_id)]
    return {"email": who.email, "name": who.name, "role": who.role, "permissions": sorted(who.permissions),
            "csrf_token": who.csrf_token, "workspace": next(w for w in mine if w["id"] == who.workspace_id), "workspaces": mine,
            "guide_seen": who.guide_seen, "user_id": who.user_id, "must_change_password": who.must_change_password, "second_factor": who.second_factor}


class Switch(BaseModel):
    workspace_id: str = Field(max_length=64)


@router.post("/me/workspace")
def switch(body: Switch, who: Reader, db: Db) -> dict[str, Any]:
    if body.workspace_id not in [w.id for w, _ in memberships(db, who.user_id)]:
        raise DomainError(404, "not_found", "That workspace does not exist.")
    db.get_one(AuthSession, who.token_hash).workspace_id = body.workspace_id
    db.commit()
    return {"ok": True}


@router.post("/me/guide")
def guide_done(who: Reader, db: Db) -> dict[str, Any]:
    db.get_one(User, who.user_id).guide_seen_at = utcnow()
    db.commit()
    return {"ok": True}


class PasswordBody(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(min_length=12, max_length=200)


@router.post("/me/password")
def new_password(body: PasswordBody, who: SignedIn, db: Db) -> dict[str, Any]:
    limiter.check(f"password:{who.user_id}", 5, 60)
    change_password(db, who, body.current, body.new)
    record(db, who.actor, "auth.password_changed", "user", who.user_id)
    db.commit()
    return {"ok": True}


@router.post("/settings/alerts/test", status_code=202)
def test_alert(who: Admin, db: Db) -> dict[str, str]:
    if not alerts.status()["on"]:
        raise DomainError(409, "alerts_off", alerts.status()["detail"])
    job = enqueue(db, who.workspace_id, "alert", {}, f"alert:test:{new_id('n')}")
    record(db, who.actor, "alert.test", "workspace", who.workspace_id)
    db.commit()
    return {"job_id": job.id}


@router.get("/settings/status")
def settings_status(who: Reader, db: Db) -> dict[str, Any]:
    """Redacted health view. No secret value, URL credential or token is ever returned."""
    cfg = get_settings()
    db.execute(text("SELECT 1"))
    try:
        lab = {"ok": True, "detail": f"State hash {LabClient().state()['state_hash'][:12]}"}
    except DomainError as err:
        lab = {"ok": False, "detail": err.message}
    waiting = list(db.scalars(select(Job).where(Job.status.in_(["queued", "running"])).order_by(Job.created_at)))
    thinking = any(j.kind in SLOW and j.status == "running" for j in waiting)  # a local model may need minutes: that is not a fault
    late = [j for j in waiting if j.status == "queued" and not (thinking and j.kind in SLOW)]
    age = (utcnow() - late[0].created_at).total_seconds() if late else 0
    loaded = anomaly.load()
    model = db.scalar(select(ModelRecord).order_by(ModelRecord.created_at.desc()).limit(1))
    return {
        "database": {"ok": True, "detail": "Connected"}, "lab": lab,
        "queue": {"ok": age < 30, "detail": "Idle" if not waiting else f"{plural(len(waiting), 'job')}, oldest {int(age)} s. Is the worker running?" if age >= 30 else f"{plural(len(waiting), 'job')} in progress"},
        "ai": ai_status(), "alerts": alerts.status(),
        "anomaly_model": {"ok": loaded is not None, "record": row(model) if model else None, "detail": loaded[1]["version"] if loaded else "Not trained. Rules still run."},
        "limits": {"plan_ttl_minutes": cfg.plan_ttl_minutes, "session_hours": cfg.session_hours, "max_body_bytes": cfg.max_body_bytes},
        "capabilities": {s: bool(getattr(cfg, f"lab_{s}_token")) for s in ("read", "execute", "scenario")},
        "demo_mode": cfg.demo_mode, "live_ai": provider_for(False) is not None, "github_token": bool(cfg.github_token),
    }
