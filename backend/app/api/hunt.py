"""Searching events, a team's own rules and watchlist, ATT&CK coverage, and the live wall."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text

from ..ai import assist
from ..audit.service import record
from ..auth.service import limiter
from ..detection.attack import DETECTORS, catalogue, technique, techniques_for
from ..hunting import service as hunting
from ..hunting.query import FIELDS, GROUPS, parse
from ..incidents.state import ACTIVE
from ..models import (
    Asset,
    Detection,
    DetectionRule,
    Evaluation,
    Event,
    Identity,
    Incident,
    IncidentEvidence,
    Indicator,
    SavedHunt,
)
from ..util import DomainError, new_id, utcnow
from .deps import Db, Investigator, Reader, Responder
from .serialize import asset_names, incident_row, row

router = APIRouter()
Severity = Literal["low", "medium", "high", "critical"]


# ---- hunting ------------------------------------------------------------------------------------

@router.get("/hunt")
def hunt(who: Reader, db: Db, q: str = "", hours: int = 24, page: int = 1) -> dict[str, Any]:
    if not 1 <= hours <= 2160 or not 1 <= page <= 400:
        raise DomainError(422, "bad_range", "Look back between 1 hour and 90 days.")
    limiter.check(f"hunt:{who.user_id}", 120, 60)
    found = hunting.search(db, who.workspace_id, q, hours, page, 50)
    return {**found, "items": [row(e) for e in found["items"]], "page": page, "size": 50}


@router.get("/hunt/fields")
def fields(who: Reader) -> dict[str, Any]:
    return {"fields": FIELDS, "groups": GROUPS}


class Sentence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=3, max_length=400)


@router.post("/hunt/draft")
def draft_search(body: Sentence, who: Reader, db: Db) -> dict[str, Any]:
    limiter.check(f"assist:{who.user_id}", 20, 60)
    return assist.draft_search(db, who.workspace_id, who.is_lab, body.text)


class HuntIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80)
    query: str = Field(min_length=1, max_length=400)


@router.get("/hunts")
def saved(who: Reader, db: Db) -> dict[str, Any]:
    return {"items": [row(h) for h in db.scalars(select(SavedHunt).where(SavedHunt.workspace_id == who.workspace_id).order_by(SavedHunt.created_at.desc()).limit(100))]}


@router.post("/hunts", status_code=201)
def save_hunt(body: HuntIn, who: Investigator, db: Db) -> dict[str, Any]:
    parse(body.query)
    item = SavedHunt(id=new_id("hunt"), workspace_id=who.workspace_id, name=body.name, query=body.query, created_by=who.email, created_at=utcnow())
    db.add(item)
    db.commit()
    return row(item)


@router.post("/hunts/{hunt_id}/delete")
def delete_hunt(hunt_id: str, who: Investigator, db: Db) -> dict[str, bool]:
    db.delete(_own(db, who, SavedHunt, hunt_id))
    db.commit()
    return {"ok": True}


def _own(db: Any, who: Any, model: Any, key: str) -> Any:
    item = db.get(model, key)
    if item is None or item.workspace_id != who.workspace_id:
        raise DomainError(404, "not_found", "That does not exist here.")
    return item


# ---- rules ----------------------------------------------------------------------------------------

class RuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=100)
    query: str = Field(min_length=1, max_length=400)
    group_by: Literal["ip", "account", "asset", "none"]
    threshold: int = Field(ge=1, le=1000)
    window_minutes: int = Field(ge=1, le=1440)
    severity: Severity
    technique: str | None = Field(default=None, max_length=20)
    opens_incident: bool = True


def _check(body: RuleIn) -> None:
    if not parse(body.query):
        raise DomainError(422, "bad_query", "Write at least one term, so the rule does not match everything.")
    if body.technique and body.technique not in catalogue()["techniques"]:
        raise DomainError(422, "unknown_technique", "Choose a technique from the list.")


def _hits(db: Any, workspace_id: str, days: int = 30) -> tuple[Counter[str], dict[str, str]]:
    rows = db.execute(select(Detection.detector, func.count(), func.max(Detection.created_at)).where(
        Detection.workspace_id == workspace_id, Detection.created_at > utcnow() - timedelta(days=days)).group_by(Detection.detector)).all()
    return Counter({d: n for d, n, _ in rows}), {d: at.isoformat() for d, _, at in rows}


def _quality(db: Any, workspace_id: str) -> dict[str, dict[str, int]]:
    """What people decided about the incidents each detector took part in. Only their verdicts count, so this never guesses."""
    out: dict[str, dict[str, int]] = defaultdict(lambda: {"incidents": 0, "false_alarms": 0, "expected": 0})
    rows = db.execute(select(Detection.detector, Incident.verdict, func.count(func.distinct(Incident.id))).select_from(Incident)
                      .join(IncidentEvidence, IncidentEvidence.incident_id == Incident.id).join(Detection, Detection.id == IncidentEvidence.ref_id)
                      .where(Incident.workspace_id == workspace_id, Incident.is_benchmark.is_(False), IncidentEvidence.ref_type == "detection")
                      .group_by(Detection.detector, Incident.verdict)).all()
    for detector, verdict, count in rows:
        out[detector]["incidents"] += count
        if verdict in ("false_alarm", "expected"):
            out[detector]["false_alarms" if verdict == "false_alarm" else "expected"] += count
    return out


@router.get("/rules")
def rules(who: Reader, db: Db) -> dict[str, Any]:
    hits, last = _hits(db, who.workspace_id)
    quality = _quality(db, who.workspace_id)
    scope = "lab" if who.is_lab else "live"
    own = db.scalars(select(DetectionRule).where(DetectionRule.workspace_id == who.workspace_id).order_by(DetectionRule.number))
    return {
        "built_in": [{**d.__dict__, "techniques": [technique(t) for t in d.techniques], "hits": hits[d.id], "last_hit": last.get(d.id), "quality": quality[d.id]} for d in DETECTORS if d.scope == scope],
        "own": [{**row(r), "ref": f"U-{r.number:03d}", "technique_info": technique(r.technique) if r.technique else None,
                 "hits": hits[f"U-{r.number:03d}"], "last_hit": last.get(f"U-{r.number:03d}"), "quality": quality[f"U-{r.number:03d}"]} for r in own],
        "techniques": [{"id": k, "name": v["name"]} for k, v in catalogue()["techniques"].items()], "groups": GROUPS, "opens_incidents": not who.is_lab}


@router.post("/rules/test")
def test_rule(body: RuleIn, who: Investigator, db: Db, days: int = 30) -> dict[str, Any]:
    _check(body)
    limiter.check(f"backtest:{who.user_id}", 30, 60)
    return hunting.backtest(db, who.workspace_id, body.query, body.group_by, body.threshold, body.window_minutes, min(max(days, 1), 90))


@router.post("/rules/draft")
def draft_rule(body: Sentence, who: Investigator, db: Db) -> dict[str, Any]:
    limiter.check(f"assist:{who.user_id}", 20, 60)
    return assist.draft_rule(db, who.workspace_id, who.is_lab, body.text)


@router.post("/rules", status_code=201)
def create_rule(body: RuleIn, who: Responder, db: Db) -> dict[str, Any]:
    _check(body)
    db.execute(text("SELECT pg_advisory_xact_lock(727004)"))
    number = (db.scalar(select(func.max(DetectionRule.number)).where(DetectionRule.workspace_id == who.workspace_id)) or 0) + 1
    if db.scalar(select(func.count()).select_from(DetectionRule).where(DetectionRule.workspace_id == who.workspace_id)) >= 100:  # type: ignore[operator]
        raise DomainError(409, "too_many", "100 rules is the limit. Delete one you no longer need.")
    now = utcnow()
    rule = DetectionRule(id=new_id("rule"), workspace_id=who.workspace_id, number=number, enabled=True, version=1, created_by=who.email,
                         created_at=now, updated_at=now, **body.model_dump())
    db.add(rule)
    db.flush()
    record(db, who.actor, "rule.created", "rule", rule.id, details=body.model_dump())
    db.commit()
    return row(rule)


class RulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    rule: RuleIn | None = None


@router.patch("/rules/{rule_id}")
def change_rule(rule_id: str, body: RulePatch, who: Responder, db: Db) -> dict[str, Any]:
    rule = _own(db, who, DetectionRule, rule_id)
    before = row(rule)
    if body.enabled is not None:
        rule.enabled = body.enabled
    if body.rule:
        _check(body.rule)
        for key, value in body.rule.model_dump().items():
            setattr(rule, key, value)
        rule.version += 1
    rule.updated_at = utcnow()
    record(db, who.actor, "rule.changed", "rule", rule.id, details={"before": before, "after": row(rule)})
    db.commit()
    return row(rule)


@router.post("/rules/{rule_id}/delete")
def delete_rule(rule_id: str, who: Responder, db: Db) -> dict[str, bool]:
    rule = _own(db, who, DetectionRule, rule_id)
    record(db, who.actor, "rule.deleted", "rule", rule.id, details=row(rule))
    db.delete(rule)
    db.commit()
    return {"ok": True}


# ---- watchlist --------------------------------------------------------------------------------------

class IndicatorIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["ip", "account", "sha256"]
    value: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=500)


@router.get("/watchlist")
def watchlist(who: Reader, db: Db) -> dict[str, Any]:
    out = []
    for i in db.scalars(select(Indicator).where(Indicator.workspace_id == who.workspace_id).order_by(Indicator.created_at.desc()).limit(500)):
        n, last = db.execute(select(func.count(), func.max(Detection.created_at)).where(
            Detection.workspace_id == who.workspace_id, Detection.detector == "W-LIST-01", Detection.explanation["indicator_id"].astext == i.id)).one()
        out.append({**row(i), "hits": n, "last_hit": last.isoformat() if last else None, "query": hunting.watch_query(i.kind, i.value)})
    return {"items": out}


@router.post("/watchlist", status_code=201)
def add_indicator(body: IndicatorIn, who: Investigator, db: Db) -> dict[str, Any]:
    value = body.value.strip().lower() if body.kind != "account" else body.value.strip()
    if '"' in value or not value:
        raise DomainError(422, "bad_value", "That value cannot be watched.")
    if body.kind == "ip":
        import ipaddress
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise DomainError(422, "bad_value", "Write one full IP address.") from None
    if body.kind == "sha256" and (len(value) != 64 or set(value) - set("0123456789abcdef")):
        raise DomainError(422, "bad_value", "A SHA-256 has 64 characters: digits and a to f.")
    if db.scalar(select(Indicator.id).where(Indicator.workspace_id == who.workspace_id, Indicator.kind == body.kind, Indicator.value == value)):
        raise DomainError(409, "already_listed", "That is already on the watchlist.")
    item = Indicator(id=new_id("ind"), workspace_id=who.workspace_id, kind=body.kind, value=value, note=body.note, created_by=who.email, created_at=utcnow())
    db.add(item)
    db.flush()
    record(db, who.actor, "watchlist.added", "indicator", item.id, details={"kind": item.kind, "value": item.value})
    db.commit()
    return row(item)


@router.post("/watchlist/{item_id}/delete")
def delete_indicator(item_id: str, who: Investigator, db: Db) -> dict[str, bool]:
    item = _own(db, who, Indicator, item_id)
    record(db, who.actor, "watchlist.removed", "indicator", item.id, details={"kind": item.kind, "value": item.value})
    db.delete(item)
    db.commit()
    return {"ok": True}


# ---- ATT&CK coverage ----------------------------------------------------------------------------------

@router.get("/coverage")
def coverage(who: Reader, db: Db) -> dict[str, Any]:
    data, (hits, _) = catalogue(), _hits(db, who.workspace_id)
    scope = "lab" if who.is_lab else "live"
    seen: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in DETECTORS:
        if d.scope == scope:
            for t in d.techniques:
                seen[t].append({"id": d.id, "title": d.title, "hits": hits[d.id], "kind": d.kind})
    for r in db.scalars(select(DetectionRule).where(DetectionRule.workspace_id == who.workspace_id, DetectionRule.enabled.is_(True), DetectionRule.technique.is_not(None))):
        ref = f"U-{r.number:03d}"
        seen[r.technique or ""].append({"id": ref, "title": r.name, "hits": hits[ref], "kind": "own"})
    columns = []
    for t in data["tactics"]:
        cells = [{**(technique(k) or {}), "detectors": v, "hits": sum(x["hits"] for x in v)} for k, v in seen.items()
                 if k in data["techniques"] and t["key"] in data["techniques"][k]["tactics"]]
        columns.append({**t, "seen": len({c["id"].split(".")[0] for c in cells}), "cells": sorted(cells, key=lambda c: (-c["hits"], c["id"]))})
    ai = [{**(technique(k) or {}), "detectors": v, "hits": sum(x["hits"] for x in v)} for k, v in seen.items() if k.startswith("AML.")]
    return {"version": data["version"], "notice": data["notice"], "tactics": columns, "ai": ai, "techniques": len([k for k in seen if k in data["techniques"]])}


# ---- live wall ------------------------------------------------------------------------------------------

@router.get("/wall")
def wall(who: Reader, db: Db, after: str = "") -> dict[str, Any]:
    """Everything the full-screen view needs, for the last hour."""
    now, names = utcnow(), asset_names(db, who.workspace_id)
    people = {i: n for i, n in db.execute(select(Identity.id, Identity.name).where(Identity.workspace_id == who.workspace_id))}
    since, mine = now - timedelta(hours=1), Event.workspace_id == who.workspace_id
    events = list(db.scalars(select(Event).where(mine, Event.received_at > since).order_by(Event.received_at.desc(), Event.id).limit(60)))
    minutes = [{"events": 0, "signals": 0} for _ in range(60)]
    for at, outcome in db.execute(select(Event.received_at, Event.outcome).where(mine, Event.received_at > since)):
        slot = minutes[min(59, max(0, int((at - since).total_seconds() // 60)))]
        slot["events"] += 1
        slot["signals"] += outcome in ("failure", "denied", "mismatch")
    ip = Event.fields["source_ip"].astext
    day = now - timedelta(hours=24)
    sources = [{"source": s, "failures": n, "accounts": a, "last": t.isoformat()} for s, n, a, t in db.execute(
        select(ip, func.count(), func.count(func.distinct(Event.fields["account"].astext)), func.max(Event.timestamp)).where(
            mine, Event.outcome == "failure", ip.is_not(None), Event.timestamp > day).group_by(ip).order_by(func.count().desc()).limit(8))]
    found = list(db.scalars(select(Detection).where(Detection.workspace_id == who.workspace_id, Detection.created_at > day).order_by(Detection.created_at.desc()).limit(200)))
    tally = Counter(t for d in found for t in techniques_for(d.detector, d.explanation))
    active = list(db.scalars(select(Incident).where(Incident.workspace_id == who.workspace_id, Incident.is_benchmark.is_(False), Incident.status.in_(ACTIVE)).order_by(Incident.created_at.desc()).limit(8)))
    assets = [{"id": a.id, "name": a.name, "health": a.health, "type": a.asset_type, "active": sum(a.id in i.asset_ids for i in active)}
              for a in db.scalars(select(Asset).where(Asset.workspace_id == who.workspace_id).order_by(Asset.created_at, Asset.id).limit(24))]
    return {
        "now": now.isoformat(), "minutes": minutes, "sources": sources, "assets": assets, "incidents": [incident_row(i, names) for i in active],
        "techniques": [{**(technique(t) or {"id": t, "name": t}), "count": n} for t, n in tally.most_common(8)],
        "detections": [{"id": d.id, "title": d.title, "detector": d.detector, "asset": names.get(d.asset_id, d.asset_id), "at": d.created_at.isoformat()} for d in found[:12]],
        "events": [{"id": e.id, "at": e.timestamp.isoformat(), "type": e.event_type, "action": e.action, "outcome": e.outcome, "asset_id": e.asset_id,
                    "asset": names.get(e.asset_id, e.asset_id), "who": e.fields.get("account") or people.get(e.identity_id or "", ""), "source": e.fields.get("source_ip") or e.fields.get("device") or "",
                    "real": e.source_type.startswith("observed_") and not who.is_lab} for e in events]}


@router.get("/replay")
def replay(who: Reader, db: Db) -> dict[str, Any]:
    """The recorded public attack logs, as the sensor's parser and the live rules read them. Not this company's data."""
    newest = db.scalar(select(Evaluation).where(Evaluation.kind == "real_logs", Evaluation.status == "completed").order_by(Evaluation.created_at.desc()).limit(1))
    if newest is None or "timelines" not in newest.results:
        return {"ready": False, "logs": {}}
    return {"ready": True, "logs": newest.results["timelines"], "source": newest.results["source"], "rule_failures": newest.results["rule_failures"],
            "limitations": newest.results["limitations"], "measured_at": newest.created_at.isoformat()}
