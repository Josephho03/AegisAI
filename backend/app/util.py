from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


def utcnow() -> datetime:
    return datetime.now(UTC)


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def plural(n: int, one: str, many: str = "") -> str:
    """"1 file", "2 files"."""
    return f"{n} {one if n == 1 else many or one + 's'}"


SENSITIVE = ("password", "secret", "token", "api_key", "apikey", "authorization", "cookie", "credential")


def redact(value: Any) -> Any:
    """Mask values whose key looks sensitive, at any depth."""
    if isinstance(value, dict):
        return {
            k: "[redacted]" if any(s in str(k).lower() for s in SENSITIVE) else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


class DomainError(Exception):
    """An expected refusal, safe to show to the caller."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
