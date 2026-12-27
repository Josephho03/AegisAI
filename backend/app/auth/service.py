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
from ..models import AuthSession, Membership, User
from ..util import DomainError, utcnow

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


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login(db: Session, email: str, password: str) -> tuple[str, User]:
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    try:
        hasher.verify(user.password_hash if user else _DUMMY_HASH, password)
        ok = user is not None and user.enabled
    except (VerifyMismatchError, InvalidHashError):
        ok = False
    if not ok or user is None:
        raise DomainError(401, "invalid_login", "Email or password is incorrect.")
    token, now = secrets.token_urlsafe(32), utcnow()
    db.add(AuthSession(token_hash=_hash(token), user_id=user.id, csrf_token=secrets.token_urlsafe(24),
                       created_at=now, last_used_at=now,
                       expires_at=now + timedelta(hours=get_settings().session_hours)))
    return token, user


def current(request: Request, db: Annotated[Session, Depends(get_db)]) -> Principal:
    token = request.cookies.get(COOKIE, "")
    row = db.execute(
        select(AuthSession, User, Membership)
        .join(User, User.id == AuthSession.user_id).join(Membership, Membership.user_id == User.id)
        .where(AuthSession.token_hash == _hash(token), AuthSession.revoked.is_(False),
               AuthSession.expires_at > utcnow(), User.enabled.is_(True))
    ).first()
    if not row:
        raise DomainError(401, "not_signed_in", "Sign in to continue.")
    session, user, membership = row
    if request.method not in ("GET", "HEAD") and not hmac.compare_digest(
        request.headers.get("x-csrf-token", ""), session.csrf_token
    ):
        raise DomainError(403, "csrf_failed", "Request could not be verified. Reload the page and retry.")
    if (utcnow() - session.last_used_at).total_seconds() > 60:
        session.last_used_at = utcnow()
        db.commit()
    return Principal(user.id, user.email, user.name, membership.role, membership.workspace_id,
                     session.csrf_token, session.token_hash)


def need(permission: str) -> Callable[..., Principal]:
    def check(principal: Annotated[Principal, Depends(current)]) -> Principal:
        if permission not in principal.permissions:
            raise DomainError(403, "forbidden", f"Your role ({principal.role}) cannot do this.")
        return principal
    return check


def logout(db: Session, principal: Principal) -> None:
    session = db.get(AuthSession, principal.token_hash)
    if session:
        session.revoked = True
