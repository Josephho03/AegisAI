"""Length hints inside an answer's schema. A local model is held to them while it writes, so it cannot repeat itself for minutes.

An answer that is longer all the same is still accepted: these stop a model, they are no reason to throw work away.
"""

from __future__ import annotations

from typing import Any

from pydantic import Field


def most(items: int, least: int = 0, **field: Any) -> Any:
    return Field(json_schema_extra={"maxItems": items, **({"minItems": least} if least else {})}, **field)


def short(letters: int, **field: Any) -> Any:
    return Field(json_schema_extra={"maxLength": letters}, **field)
