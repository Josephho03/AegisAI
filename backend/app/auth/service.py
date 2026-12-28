from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import Actor
from ..config import get_settings
from ..db import get_db
from ..models import AuthSession, Membership, User, Workspace
from ..util import DomainError, utcnow
from . import totp
from .sealed import unseal

COOKIE = "aegis_session"
hasher = PasswordHasher()
_DUMMY_HASH = hasher.hash("timing-equalizer")

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "investigate", "ingest"}),
    "responder": frozenset({"read", "investigate", "ingest", "respond", "lab"}),
    "admin": frozenset({"read", "investigate", "ingest", "respond", "lab", "admin"}),
}


@dataclass(frozen=True)
class Principal:
    user_id: str
    email: str
    name: str
    role: str
    workspace_id: str
    csrf_token: str
    token_hash: str
    is_lab: bool = True
    guide_seen: bool = True
    must_change_password: bool = False
    second_factor: bool = False

    @property
    def permissions(self) -> frozenset[str]:
        return ROLE_PERMISSIONS[self.role]

    @property
    def actor(self) -> Actor:
        return Actor(name=self.email, role=self.role, workspace_id=self.workspace_id)


class RateLimiter:
    """Sliding window, per process. A multi-replica deployment would need a shared store."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, seconds: float) -> None:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] < now - seconds:
                hits.popleft()
            if len(hits) >= limit:
                raise DomainError(429, "rate_limited", "Too many requests. Wait a minute and try again.")
            hits.append(now)

    def clear(self) -> None:
        self._hits.clear()


limiter = RateLimiter()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _second_factor(db: Session, user: User, code: str) -> None:
    """A six-digit code from the app, or one of the single-use recovery codes."""
    if not user.totp_enabled_at or not user.totp_secret:
        return
    code = code.strip().replace(" ", "")
    if not code:
        raise DomainError(401, "second_factor_required", "Enter the 6-digit code from your authenticator app.")
    limiter.check(f"second-factor:{user.id}", 6, 300)
    locked = db.get_one(User, user.id, with_for_update=True, populate_existing=True)  # two requests cannot both spend one code
    if code.isdigit() and len(code) == 6:
        step = totp.matching_step(unseal(user.totp_secret), code, locked.totp_last_step)
        if step is not None:
            locked.totp_last_step = step
            return
    elif (used := totp.recovery_hash(code)) in locked.recovery_hashes:
        locked.recovery_hashes = [h for h in locked.recovery_hashes if h != used]
        return
    raise DomainError(401, "second_factor_wrong", "That code is not right, or it was already used. Wait for the next one and try again.")


def describe_client(agent: str) -> str:
    """A short label a person recognises. The raw header is not kept."""
    browser = next((name for key, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")) if key in agent), "")
    system = next((name for key, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS", "macOS"), ("Linux", "Linux")) if key in agent), "")
    return " on ".join(x for x in (browser, system) if x) or "Another program"


def login(db: Session, email: str, password: str, code: str = "", agent: str = "") -> tuple[str, User]:
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    try:
        hasher.verify(user.password_hash if user else _DUMMY_HASH, password)
        ok = user is not None and user.enabled
    except (VerifyMismatchError, InvalidHashError):
        ok = False
    if not ok or user is None:
        raise DomainError(401, "invalid_login", "Email or password is incorrect.")
    _second_factor(db, user, code)
    token, now = secrets.token_urlsafe(32), utcnow()
    mine = [w for w, _ in memberships(db, user.id)]
    if not mine:
        raise DomainError(403, "no_workspace", "This account has no workspace.")
    last = db.scalar(select(AuthSession.workspace_id).where(AuthSession.user_id == user.id).order_by(AuthSession.last_used_at.desc()).limit(1))
    workspace = last if last in [w.id for w in mine] else mine[0].id
    db.add(AuthSession(token_hash=hash_token(token), user_id=user.id, workspace_id=workspace, csrf_token=secrets.token_urlsafe(24),
                       created_at=now, last_used_at=now, client=describe_client(agent),
                       expires_at=now + timedelta(hours=get_settings().session_hours)))
    user.last_login_at = now
    return token, user


def memberships(db: Session, user_id: str) -> list[tuple[Workspace, str]]:
    """The user's workspaces, with the practice lab first."""
    rows = db.execute(select(Workspace, Membership.role).join(Membership, Membership.workspace_id == Workspace.id)
                      .where(Membership.user_id == user_id).order_by(Workspace.is_lab.desc(), Workspace.id))
    return [(w, r) for w, r in rows]


def current(request: Request, db: Annotated[Session, Depends(get_db)]) -> Principal:
    token = request.cookies.get(COOKIE, "")
    row = db.execute(
        select(AuthSession, User, Membership, Workspace)
        .join(User, User.id == AuthSession.user_id).join(
            Membership, (Membership.user_id == User.id) & (Membership.workspace_id == AuthSession.workspace_id))
        .join(Workspace, Workspace.id == AuthSession.workspace_id)
        .where(AuthSession.token_hash == hash_token(token), AuthSession.revoked.is_(False),
               AuthSession.expires_at > utcnow(), User.enabled.is_(True))
    ).first()
    if not row:
        raise DomainError(401, "not_signed_in", "Sign in to continue.")
    session, user, membership, workspace = row
    if request.method not in ("GET", "HEAD") and not hmac.compare_digest(
        request.headers.get("x-csrf-token", ""), session.csrf_token
    ):
        raise DomainError(403, "csrf_failed", "Request could not be verified. Reload the page and retry.")
    if (utcnow() - session.last_used_at).total_seconds() > 60:
        session.last_used_at = utcnow()
        db.commit()
    return Principal(user.id, user.email, user.name, membership.role, membership.workspace_id,
                     session.csrf_token, session.token_hash, workspace.is_lab, user.guide_seen_at is not None,
                     user.must_change_password, user.totp_enabled_at is not None)


def need(permission: str) -> Callable[..., Principal]:
    def check(principal: Annotated[Principal, Depends(current)]) -> Principal:
        if principal.must_change_password:
            raise DomainError(403, "password_change_required", "Choose your own password first.")
        if permission not in principal.permissions:
            raise DomainError(403, "forbidden", f"Your role ({principal.role}) cannot do this.")
        return principal
    return check


def check_password(user: User, password: str) -> None:
    try:
        hasher.verify(user.password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        raise DomainError(403, "wrong_password", "The current password is not right.") from None


def change_password(db: Session, principal: Principal, old: str, new: str) -> None:
    user = db.get_one(User, principal.user_id)
    check_password(user, old)
    if new == old:
        raise DomainError(422, "same_password", "Choose a password that is different from the current one.")
    user.password_hash, user.must_change_password = hasher.hash(new), False
    end_sessions(db, user.id, keep=principal.token_hash)


def end_sessions(db: Session, user_id: str, keep: str = "") -> int:
    others = list(db.scalars(select(AuthSession).where(
        AuthSession.user_id == user_id, AuthSession.token_hash != keep, AuthSession.revoked.is_(False), AuthSession.expires_at > utcnow())))
    for other in others:
        other.revoked = True
    return len(others)


def logout(db: Session, principal: Principal) -> None:
    session = db.get(AuthSession, principal.token_hash)
    if session:
        session.revoked = True
