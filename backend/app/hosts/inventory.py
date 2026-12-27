"""What exists on a real computer besides files: accounts, open ports and things that start by themselves."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record
from ..models import Asset, Sensor
from ..telemetry.service import EventIn
from ..util import DomainError, new_id, utcnow

FRESH = timedelta(minutes=3)
WORDS = {"account": "account {}", "port": "port {}", "startup": "startup item {}"}


class Startup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=300)
    sha256: str = Field(pattern="^[0-9a-f]{64}$")


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accounts: list[str] | None = Field(max_length=500)  # None: this part could not be read, which is not the same as empty
    ports: list[int] | None = Field(max_length=500)
    startup: list[Startup] | None = Field(max_length=1000)


def items_of(body: Inventory) -> dict[str, dict[str, str] | None]:
    return {
        "account": None if body.accounts is None else {a[:200]: "" for a in body.accounts},
        "port": None if body.ports is None else {str(p): "" for p in body.ports},
        "startup": None if body.startup is None else {s.name: s.sha256 for s in body.startup}}


def differences(approved: dict[str, Any], live: dict[str, Any]) -> list[dict[str, str]]:
    """New or changed since the approval. Something that went away is not a danger, and unread parts say nothing."""
    return [{"kind": kind, "name": name, "mark": mark, "action": f"{kind}_changed" if name in approved[kind] else f"{kind}_added",
             "label": WORDS[kind].format(name)}
            for kind in WORDS if approved.get(kind) is not None and live.get(kind) is not None
            for name, mark in live[kind].items() if approved[kind].get(name) != mark]


def report(db: Session, sensor: Sensor, body: Inventory) -> list[EventIn]:
    """One event when something appears, not one every minute while it stays."""
    before, live, now = sensor.inventory, items_of(body), utcnow()
    merged = {k: live[k] if live[k] is not None else before.get(k) for k in WORDS}
    out = []
    if sensor.approved_inventory:
        # A part that could not be read at approval time starts being compared from its first reading.
        first = {k: v for k, v in merged.items() if v is not None and sensor.approved_inventory.get(k) is None}
        if first:
            sensor.approved_inventory = {**sensor.approved_inventory, **first}
        known = {(d["kind"], d["name"], d["mark"]) for d in differences(sensor.approved_inventory, before)} if before else set()
        for d in differences(sensor.approved_inventory, merged):
            if (d["kind"], d["name"], d["mark"]) not in known:
                out.append(EventIn(
                    source=sensor.id, source_event_id=new_id("inv"), source_type="observed_host", timestamp=now, asset_id=sensor.asset_id,
                    event_type="inventory", action=d["action"], outcome="mismatch",
                    fields={"kind": d["kind"], "name": d["name"], "resource": f"{d['kind']}/{d['name']}"[:300], "label": d["label"], "observed_hash": d["mark"] or None}))
    sensor.inventory, sensor.inventory_at = merged, now
    return out


def approve(db: Session, actor: Actor, sensor: Sensor, reason: str, only: list[tuple[str, str, str]] | None = None) -> int:
    """Accept what is there now, or exactly the items a person reviewed."""
    if not sensor.inventory:
        raise DomainError(409, "no_inventory", "This computer has not reported its accounts, ports and startup items yet.")
    new = differences(sensor.approved_inventory, sensor.inventory) if sensor.approved_inventory else []
    if only is None:
        sensor.approved_inventory = dict(sensor.inventory)
    else:
        new = [d for d in new if (d["kind"], d["name"], d["mark"]) in only]
        approved = {k: dict(v) if v is not None else None for k, v in (sensor.approved_inventory or {}).items()}
        for d in new:
            approved[d["kind"]][d["name"]] = d["mark"]  # type: ignore[index]
        sensor.approved_inventory = approved
    asset = db.get(Asset, sensor.asset_id)
    record(db, actor, "inventory.approved", "sensor", sensor.id, reason=reason, details={"items": [d["label"] for d in new][:100]})
    activity(db, sensor.workspace_id, "baseline", f"{actor.name} approved the accounts, ports and startup items on {asset.name if asset else 'a computer'}")
    return len(new)


def view(sensor: Sensor) -> dict[str, Any]:
    live, approved = sensor.inventory or {}, sensor.approved_inventory
    new = differences(approved, live) if approved else []
    marks = {(d["kind"], d["name"]) for d in new}
    return {
        "reported_at": sensor.inventory_at.isoformat() if sensor.inventory_at else None, "approved": approved is not None, "new": len(new),
        "unread": [k for k in WORDS if live and live.get(k) is None],
        "items": {k: [{"name": n, "new": (k, n) in marks} for n in sorted(live.get(k) or {}, key=lambda n: ((k, n) not in marks, int(n) if k == "port" else 0, n))] for k in WORDS}}

