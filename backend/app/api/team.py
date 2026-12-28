"""People, their roles, two-step sign-in and their open sessions."""

from __future__ import annotations

import re
import secrets
from typing import Any, Literal

import segno
from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text

from ..audit.service import record
from ..auth import service as auth
from ..auth import totp
from ..auth.sealed import seal, unseal
from ..models import AuthSession, Membership, User, Workspace
from ..util import DomainError, new_id, utcnow
from .deps import Admin, Db, Reader, SignedIn

router = APIRouter()
Role = Literal["viewer", "analyst", "responder", "admin"]
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}$")


@router.get("/people")
def people(who: Reader, db: Db) -> dict[str, Any]:
    """Names for choosing an owner. Everyone signed in may see them."""
    rows = db.execute(select(User.id, User.name, User.email, Membership.role).join(Membership, Membership.user_id == User.id)
                      .where(Membership.workspace_id == who.workspace_id, User.enabled.is_(True)).order_by(User.name))
    return {"items": [{"id": i, "name": n, "email": e, "role": r, "me": i == who.user_id} for i, n, e, r in rows]}


def _view(user: User, role: str) -> dict[str, Any]:
    return {"id": user.id, "name": user.name, "email": user.email, "role": role, "enabled": user.enabled, "second_factor": user.totp_enabled_at is not None,
            "must_change_password": user.must_change_password, "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None}


@router.get("/team")
def team(who: Admin, db: Db) -> dict[str, Any]:
    rows = db.execute(select(User, Membership.role).join(Membership, Membership.user_id == User.id).where(Membership.workspace_id == who.workspace_id).order_by(User.name))
    return {"items": [_view(u, r) for u, r in rows]}


class PersonIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=200)
    name: str = Field(min_length=1, max_length=100)
    role: Role


def _temporary(user: User) -> str:
    """Shown once to the admin. The person must replace it at their first sign-in."""
    password = secrets.token_urlsafe(12)
    user.password_hash, user.must_change_password = auth.hasher.hash(password), True
    return password


@router.post("/team", status_code=201)
def add_person(body: PersonIn, who: Admin, db: Db) -> dict[str, Any]:
    email = body.email.strip().lower()
    if not EMAIL.match(email):
        raise DomainError(422, "bad_email", "That does not look like an email address.")
    if db.scalar(select(User.id).where(User.email == email)):
        raise DomainError(409, "already_exists", "Someone already uses that email address.")
    user = User(id=new_id("usr"), email=email, name=body.name.strip(), password_hash="", recovery_hashes=[])
    password = _temporary(user)
    db.add(user)
    db.flush()
    # A person belongs to every workspace the admin belongs to: the lab to practise in and the real systems.
    for workspace, role in auth.memberships(db, who.user_id):
        if role == "admin":
            db.add(Membership(user_id=user.id, workspace_id=workspace.id, role=body.role))
    record(db, who.actor, "team.added", "user", user.id, details={"email": email, "role": body.role})
    db.commit()
    return {**_view(user, body.role), "temporary_password": password}


def _member(db: Any, who: Any, user_id: str) -> tuple[User, Membership]:
    db.execute(text("SELECT pg_advisory_xact_lock(727005)"))  # two admins cannot demote each other at the same moment
    found = db.execute(select(User, Membership).join(Membership, Membership.user_id == User.id)
                       .where(User.id == user_id, Membership.workspace_id == who.workspace_id)).first()
    if not found:
        raise DomainError(404, "not_found", "That person is not in this team.")
    return found[0], found[1]


class PersonPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    enabled: bool | None = None


@router.patch("/team/{user_id}")
def change_person(user_id: str, body: PersonPatch, who: Admin, db: Db) -> dict[str, Any]:
    user, member = _member(db, who, user_id)
    if user.id == who.user_id:
        raise DomainError(409, "yourself", "You cannot change your own role or switch yourself off. Ask another admin.")
    before = {"role": member.role, "enabled": user.enabled}
    shared = [w.id for w, r in auth.memberships(db, who.user_id) if r == "admin"]
    if body.role:
        for m in db.scalars(select(Membership).where(Membership.user_id == user.id, Membership.workspace_id.in_(shared))):
            m.role = body.role
    if body.enabled is not None:
        user.enabled = body.enabled
    if body.role or body.enabled is False:
        auth.end_sessions(db, user.id)  # the old permissions stop now, not when the session runs out
    record(db, who.actor, "team.changed", "user", user.id, details={"before": before, "after": body.model_dump(exclude_none=True)})
    db.commit()
    return _view(user, body.role or member.role)


@router.post("/team/{user_id}/reset")
def reset_access(user_id: str, who: Admin, db: Db) -> dict[str, Any]:
    """For someone who lost their password or phone: a new temporary password, and two-step sign-in off."""
    user, member = _member(db, who, user_id)
    if user.id == who.user_id:
        raise DomainError(409, "yourself", "Change your own password under Settings.")
    password = _temporary(user)
    user.totp_secret = user.totp_enabled_at = user.totp_last_step = None
    user.recovery_hashes = []
    auth.end_sessions(db, user.id)
    record(db, who.actor, "team.reset", "user", user.id)
    db.commit()
    return {**_view(user, member.role), "temporary_password": password}


# ---- two-step sign-in -----------------------------------------------------------------------------

@router.post("/me/second-factor")
def start_second_factor(who: SignedIn, db: Db) -> dict[str, Any]:
    user = db.get_one(User, who.user_id)
    if user.totp_enabled_at:
        raise DomainError(409, "already_on", "Two-step sign-in is already on.")
    secret = totp.new_secret()
    user.totp_secret, user.totp_last_step = seal(secret), None
    db.commit()
    code = segno.make(totp.uri(secret, user.email), error="m")
    return {"key": secret, "qr": ["".join("1" if cell else "0" for cell in line) for line in code.matrix]}


class CodeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=6, max_length=20)


@router.post("/me/second-factor/confirm")
def confirm_second_factor(body: CodeBody, who: SignedIn, db: Db) -> dict[str, Any]:
    """On only after one correct code, so nobody locks themselves out with an app that was never set up."""
    auth.limiter.check(f"second-factor:{who.user_id}", 6, 300)
    user = db.get_one(User, who.user_id, with_for_update=True)
    if user.totp_enabled_at or not user.totp_secret:
        raise DomainError(409, "not_started", "Start again to get a new code to scan.")
    step = totp.matching_step(unseal(user.totp_secret), body.code.strip().replace(" ", ""), user.totp_last_step)
    if step is None:
        raise DomainError(422, "second_factor_wrong", "That code is not right. Check that the clock on your phone is set automatically.")
    codes = totp.recovery_codes()
    user.totp_enabled_at, user.totp_last_step, user.recovery_hashes = utcnow(), step, [totp.recovery_hash(c) for c in codes]
    auth.end_sessions(db, user.id, keep=who.token_hash)
    record(db, who.actor, "auth.second_factor_on", "user", user.id)
    db.commit()
    return {"recovery_codes": codes}


class PasswordOnly(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(max_length=200)


@router.post("/me/second-factor/off")
def stop_second_factor(body: PasswordOnly, who: SignedIn, db: Db) -> dict[str, bool]:
    auth.limiter.check(f"password:{who.user_id}", 5, 60)
    user = db.get_one(User, who.user_id)
    auth.check_password(user, body.password)
    user.totp_secret = user.totp_enabled_at = user.totp_last_step = None
    user.recovery_hashes = []
    record(db, who.actor, "auth.second_factor_off", "user", user.id)
    db.commit()
    return {"ok": True}


# ---- sessions ---------------------------------------------------------------------------------------

@router.get("/me/sessions")
def sessions(who: SignedIn, db: Db) -> dict[str, Any]:
    rows = db.execute(select(AuthSession, Workspace.name).join(Workspace, Workspace.id == AuthSession.workspace_id).where(
        AuthSession.user_id == who.user_id, AuthSession.revoked.is_(False), AuthSession.expires_at > utcnow()).order_by(AuthSession.last_used_at.desc()))
    return {"items": [{"id": s.token_hash[:16], "client": s.client or "Unknown program", "created_at": s.created_at.isoformat(), "last_used_at": s.last_used_at.isoformat(),
                       "current": s.token_hash == who.token_hash} for s, _ in rows]}


@router.post("/me/sessions/end-others")
def end_others(who: SignedIn, db: Db) -> dict[str, int]:
    ended = auth.end_sessions(db, who.user_id, keep=who.token_hash)
    record(db, who.actor, "auth.sessions_ended", "user", who.user_id, details={"count": ended})
    db.commit()
    return {"ended": ended}
