from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Query
from sqlalchemy.orm import Session

from ..auth.service import Principal, current, need
from ..db import get_db
from ..models import Incident
from ..util import DomainError

Db = Annotated[Session, Depends(get_db)]
SignedIn = Annotated[Principal, Depends(current)]  # also before a first password change
Reader = Annotated[Principal, Depends(need("read"))]
Investigator = Annotated[Principal, Depends(need("investigate"))]
Ingestor = Annotated[Principal, Depends(need("ingest"))]
Responder = Annotated[Principal, Depends(need("respond"))]
LabOperator = Annotated[Principal, Depends(need("lab"))]
Admin = Annotated[Principal, Depends(need("admin"))]
Page = Annotated[int, Query(ge=1, le=10_000)]
Size = Annotated[int, Query(ge=1, le=100)]


def own_incident(db: Session, who: Principal, incident_id: str, lock: bool = False) -> Incident:
    incident = db.get(Incident, incident_id, with_for_update=lock or None)
    if incident is None or incident.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That incident does not exist.")
    return incident
