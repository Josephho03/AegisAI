from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import mapped_column

from ..util import utcnow

Pk = Annotated[str, mapped_column(String(64), primary_key=True)]
Str = Annotated[str, mapped_column(String(200))]
Ts = Annotated[datetime, mapped_column(DateTime(timezone=True), default=utcnow)]
TsNull = Annotated[datetime | None, mapped_column(DateTime(timezone=True))]
Json = Annotated[Any, mapped_column(JSONB)]
Ws = Annotated[str, mapped_column(ForeignKey("workspaces.id"), index=True)]
