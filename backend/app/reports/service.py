from __future__ import annotations

import csv
import io
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..api.serialize import asset_names, incident_row, plan_full, row
from ..detection.service import incident_detections, incident_events
from ..hosts.channel import is_lab
from ..models import Finding, Incident, IncidentTransition, PolicyDecision, ResponsePlan, VerificationCheck
from ..util import digest, redact, utcnow

LAB_NOTE = "All people, accounts, documents and settings are fictional and live in an isolated lab."
LIVE_NOTE = "This describes a real system. It covers only what AegisAI was allowed to see: sign-ins, watched files, accounts, open ports, startup items and repository settings."
LIMITATIONS = [
    "Verification covers the declared checks only. It does not prove that nothing else changed.",
    "An anomaly score ranks unusual activity. It is not a probability of compromise.",
]


def build(db: Session, incident: Incident) -> dict[str, Any]:
    finding = db.scalar(select(Finding).where(Finding.incident_id == incident.id, Finding.status == "current"))

    def rows(model: Any, order: Any) -> list[dict[str, Any]]:
        return [row(x) for x in db.scalars(select(model).where(model.incident_id == incident.id).order_by(order))]

    body = redact({
        "generated_at": utcnow().isoformat(), "incident": incident_row(incident, asset_names(db, incident.workspace_id)),
        "timeline": rows(IncidentTransition, IncidentTransition.id), "events": [row(e) for e in incident_events(db, incident.id)],
        "detections": [row(d) for d in incident_detections(db, incident.id)], "finding": row(finding) if finding else None,
        "plans": [plan_full(db, p) for p in db.scalars(select(ResponsePlan).where(ResponsePlan.incident_id == incident.id).order_by(ResponsePlan.created_at))],
        "policy_decisions": rows(PolicyDecision, PolicyDecision.created_at), "verification": rows(VerificationCheck, VerificationCheck.created_at),
        "limitations": [LAB_NOTE if is_lab(db, incident.workspace_id) else LIVE_NOTE, *LIMITATIONS]})
    return {**body, "content_hash": digest({k: v for k, v in body.items() if k != "generated_at"})}


def safe_cell(value: Any) -> str:
    """A leading =, +, -, @, tab or CR would be run as a formula by spreadsheet programs."""
    text = "" if value is None else str(value)
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(report: dict[str, Any]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["section", "time", "id", "what", "result", "detail"])

    def add(*cells: Any) -> None:
        writer.writerow([safe_cell(c) for c in cells])

    i = report["incident"]
    add("incident", i["created_at"], i["ref"], i["title"], i["status"], i["impact"])
    for e in report["events"]:
        add("event", e["timestamp"], e["id"], f"{e['event_type']}/{e['action']}", e["outcome"], f"{e['source_type']}; {e['identity_id'] or '-'}; {e['fields']}")
    for d in report["policy_decisions"]:
        add("policy", d["created_at"], d["id"], f"{d['proposal']['action_type']} on {d['proposal']['target']}", d["effect"], d["reason"])
    for v in report["verification"]:
        add("check", v["created_at"], v["id"], v["name"], "pass" if v["passed"] else "fail", f"expected {v['expected']}; observed {v['observed']}")
    for t in report["timeline"]:
        add("status", t["at"], "", f"{t['from_status']} to {t['to_status']}", "", t["reason"])
    return out.getvalue()
