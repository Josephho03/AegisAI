"""Closing incidents on real systems whose repair a person does by hand, outside AegisAI."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit.service import Actor, system_actor
from ..connectors import github
from ..detection.service import incident_detections, incident_events
from ..hunting.query import compile_query
from ..hunting.service import group_of, watch_query
from ..incidents.state import transition
from ..models import Asset, DetectionRule, Event, HostFile, Incident, Indicator, Sensor
from ..plans.service import close_plans
from ..recovery import verifier
from ..recovery.verifier import Check
from ..util import DomainError, utcnow
from . import inventory
from .service import approve_files, is_online

MANUAL = ("login_attack", "host_account_compromise", "repo_exposure", "host_inventory_change", "rule_match")
QUIET = timedelta(minutes=10)


def _new_items(db: Session, incident: Incident) -> list[tuple[str, str, str]]:
    return list(dict.fromkeys((e.fields["kind"], e.fields["name"], e.fields.get("observed_hash") or "") for e in incident_events(db, incident.id)
                              if e.event_type == "inventory" and e.outcome == "mismatch"))


def _quiet(db: Session, incident: Incident) -> list[Check]:
    """For a person's own rule: resolved means that what it looks for has stopped."""
    checks, since = [], utcnow() - QUIET
    for det in incident_detections(db, incident.id):
        if det.incident_type != "rule_match":
            continue
        if "rule_id" in det.explanation:
            rule = db.get(DetectionRule, det.explanation["rule_id"])
            query, group, key = det.explanation["query"], rule.group_by if rule else "none", det.explanation["subject"].split("|")[0]
        else:
            item = db.get(Indicator, det.explanation["indicator_id"])
            query, group, key = (watch_query(item.kind, item.value) if item else ""), "none", "all"
        hits = [e for e in db.scalars(select(Event).where(compile_query(db, incident.workspace_id, query), Event.timestamp > since).limit(1000))
                if group == "none" or group_of(e, group) == key] if query else []
        checks.append(Check(f"{det.title}: nothing new for 10 minutes"[:200], not hits, "0", str(len(hits))))
    return checks


def _checks(db: Session, incident: Incident) -> list[Check]:
    asset = db.get(Asset, incident.asset_ids[0])
    if asset is None:
        return []
    if incident.incident_type == "repo_exposure":
        live, approved = github.read(asset.name), asset.posture.get("approved") or {}
        asset.posture = {**asset.posture, "live": live, "checked_at": utcnow().isoformat()}
        changed = {c["key"] for e in incident_events(db, incident.id) for c in e.fields.get("changes", [])}
        asset.health = "degraded" if github.drift(approved, live) else "healthy"
        return [Check(f"{github.LABELS[k]} is back to the approved value", approved.get(k) == live.get(k), str(approved.get(k)), str(live.get(k))) for k in sorted(changed)]
    if incident.incident_type == "rule_match":
        return _quiet(db, incident)
    sensor = db.scalar(select(Sensor).where(Sensor.asset_id == asset.id))
    if incident.incident_type == "host_inventory_change":
        now = utcnow()
        recent = bool(sensor and is_online(sensor) and sensor.inventory_at and sensor.inventory_at > now - inventory.FRESH)
        live = sensor.inventory if sensor else {}
        checks = [Check("The computer listed its accounts, ports and startup items in the last 3 minutes", recent, "a fresh list", "a fresh list" if recent else "no fresh list")]
        for kind, name, mark in _new_items(db, incident):
            there = (live.get(kind) or {}).get(name) == mark
            checks.append(Check(f"{inventory.WORDS[kind].format(name).capitalize()} is gone or back to normal"[:200], live.get(kind) is not None and not there, "not there", "still there" if there else "not there"))
        return checks
    reading = bool(sensor and is_online(sensor) and not sensor.sources.get("error"))
    events = [e for e in incident_events(db, incident.id) if e.event_type == "auth"]
    sources = sorted({e.fields["source_ip"] for e in events if e.outcome == "failure"})

    def count(outcome: str, *more: Any) -> int:
        return db.scalar(select(func.count()).select_from(Event).where(
            Event.asset_id == asset.id, Event.event_type == "auth", Event.outcome == outcome, Event.fields["source_ip"].astext.in_(sources), *more)) or 0

    now = utcnow()
    checks = [Check("The computer is still reporting its sign-ins", reading, "reporting", "reporting" if reading else "not reporting")]
    tries = count("failure", Event.timestamp > now - QUIET)
    checks.append(Check("No failed sign-ins from those addresses for 10 minutes", tries == 0, "0", str(tries)))
    got_in = count("success", Event.timestamp > (now - QUIET if incident.incident_type == "host_account_compromise" else incident.first_event_at))
    checks.append(Check("Nobody signed in from those addresses " + ("for 10 minutes" if incident.incident_type == "host_account_compromise" else "since the attack began"),
                        got_in == 0, "0", str(got_in)))
    return checks


def confirm(db: Session, incident: Incident, actor: Actor, reason: str) -> None:
    if incident.status != "INVESTIGATING":
        return
    checks = _checks(db, incident)
    transition(db, incident, "PLAN_READY", actor, f"Steps done by hand: {reason}")
    who = system_actor("verifier", incident.workspace_id)
    transition(db, incident, "VERIFYING", who, "Checking the real system")
    if verifier.save(db, incident.id, "final", checks):
        incident.contained_at = incident.contained_at or utcnow()
        transition(db, incident, "RESOLVED", who, f"All {len(checks)} independent checks passed")
    else:
        transition(db, incident, "FAILED", who, "A check failed, so this is not resolved. " + "; ".join(c.name for c in checks if not c.passed))
    db.commit()


def accept_change(db: Session, actor: Actor, incident: Incident, reason: str) -> None:
    asset = db.get(Asset, incident.asset_ids[0]) if incident.asset_ids else None
    if asset is None or incident.incident_type not in ("host_file_change", "repo_exposure", "host_inventory_change"):
        raise DomainError(409, "not_acceptable", "Only a change on a computer or repository can be accepted.")
    if incident.incident_type == "repo_exposure":
        github.approve(db, actor, asset, reason)
    else:
        sensor = db.scalar(select(Sensor).where(Sensor.asset_id == asset.id))
        if sensor is None:
            raise DomainError(409, "not_acceptable", "That computer is no longer connected.")
        if incident.incident_type == "host_inventory_change":
            inventory.approve(db, actor, sensor, reason, _new_items(db, incident))
            close_plans(db, incident, "closed")
            transition(db, incident, "DISMISSED", actor, f"Accepted as normal for this computer: {reason}")
            return
        # Approve exactly the versions in the evidence. Anything newer needs another look.
        seen = {e.fields["resource"]: e.fields["observed_hash"] for e in incident_events(db, incident.id)
                if e.event_type == "integrity" and e.outcome == "mismatch"}
        still = [i for i, live, ok in db.execute(select(HostFile.id, HostFile.live_hash, HostFile.approved_hash).where(HostFile.id.in_(seen))) if live != ok]
        approve_files(db, actor, sensor, still, reason, seen)
    close_plans(db, incident, "closed")
    transition(db, incident, "DISMISSED", actor, f"Change accepted as the new approved version: {reason}")
