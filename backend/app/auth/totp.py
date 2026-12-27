"""Time-based one-time codes (RFC 6238), as used by every authenticator app. Standard library only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, step: int) -> str:
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()  # noqa: S324 - fixed by the standard apps implement
    offset = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_step(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """The time step this code belongs to, allowing one step of clock error. A step that was used once never works again."""
    current = int((time.time() if now is None else now) // STEP)
    for step in (current, current - 1, current + 1):
        if hmac.compare_digest(code_at(secret, step), code) and (last_step is None or step > last_step):
            return step
    return None


def uri(secret: str, account: str) -> str:
    return f"otpauth://totp/AegisAI:{quote(account)}?secret={secret}&issuer=AegisAI&algorithm=SHA1&digits=6&period={STEP}"


def recovery_codes(count: int = 8) -> list[str]:
    alphabet = "23456789abcdefghjkmnpqrstuvwxyz"  # no characters that look alike
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(2)) for _ in range(count)]


def recovery_hash(code: str) -> str:
    """The codes are random and long, so a plain hash is enough: there is nothing to guess."""
    return hashlib.sha256(code.strip().lower().replace(" ", "").encode()).hexdigest()
