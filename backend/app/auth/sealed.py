"""Encrypts the few secrets that must be readable again, so a stolen database or backup does not contain them.

The key lives in .env (AEGIS_SECRET_KEY) and never in the database. Installations from before this setting
use a key made from the database password until the setup script has added a real one.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.engine import make_url

from ..config import get_settings
from ..util import DomainError

MARK = "sealed:"


def _keys() -> list[Fernet]:
    s = get_settings()
    out = []
    for source in (s.secret_key, make_url(s.database_url).password or ""):
        if source:
            made = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"aegis two-step keys").derive(source.encode())
            out.append(Fernet(base64.urlsafe_b64encode(made)))
    return out


def seal(plain: str) -> str:
    return MARK + _keys()[0].encrypt(plain.encode()).decode()


def unseal(stored: str) -> str:
    if not stored.startswith(MARK):
        return stored  # written before this version; `seal_old` replaces it at the next start
    for key in _keys():
        try:
            return key.decrypt(stored.removeprefix(MARK).encode()).decode()
        except InvalidToken:
            continue
    raise DomainError(503, "key_changed", "Two-step sign-in cannot be checked, because AEGIS_SECRET_KEY changed. Put the old value back in .env, or let an administrator reset your second step.")
