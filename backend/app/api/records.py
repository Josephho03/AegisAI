from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Response
from sqlalchemy import or_, select

from ..audit.service import record, verify_chain
from ..models import AuditEvent, Incident
from ..reports.service import build, to_csv
from .deps import Db, Page, Reader, Size, own_incident
from .serialize import asset_names, incident_row, paged, row

router = APIRouter()


@router.get("/reports")
def reports(who: Reader, db: Db, page: Page = 1, size: Size = 20) -> dict[str, Any]:
    stmt = select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False)).order_by(Incident.created_at.desc())
    items, total = paged(db, stmt, page, size)
    names = asset_names(db, who.workspace_id)
    return {"items": [incident_row(i, names) for i in items], "total": total, "page": page}


@router.get("/incidents/{incident_id}/report")
def report(incident_id: str, who: Reader, db: Db, format: Literal["json", "csv", "view"] = "view") -> Response:
    incident = own_incident(db, who, incident_id)
    body = build(db, incident)
    if format != "view":
        record(db, who.actor, "report.exported", "incident", incident.id, details={"format": format, "content_hash": body["content_hash"]})
        db.commit()
    name = f"INC-{incident.number:04d}"
    if format == "csv":
        return Response(to_csv(body), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    headers = {"Content-Disposition": f'attachment; filename="{name}.json"'} if format == "json" else {}
    return Response(json.dumps(body, indent=2, default=str), media_type="application/json", headers=headers)


@router.get("/audit")
def audit(who: Reader, db: Db, q: str = "", outcome: str = "", page: Page = 1, size: Size = 30) -> dict[str, Any]:
    stmt = select(AuditEvent).where(AuditEvent.workspace_id == who.workspace_id).order_by(AuditEvent.id.desc())
    if q:
        stmt = stmt.where(or_(*[c.icontains(q, autoescape=True) for c in (AuditEvent.actor, AuditEvent.action, AuditEvent.entity_id, AuditEvent.reason)]))
    if outcome:
        stmt = stmt.where(AuditEvent.outcome == outcome)
    items, total = paged(db, stmt, page, size)
    return {"items": [row(a) for a in items], "total": total, "page": page, "size": size}


@router.get("/audit/integrity")
def integrity(who: Reader, db: Db) -> dict[str, Any]:
    return verify_chain(db, who.workspace_id)
