"""Real computers: enrolment, what their sensors report, and the approved versions of their files."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta
from functools import cache
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record
from ..config import get_settings
from ..models import Asset, Baseline, HostFile, Identity, Incident, Sensor
from ..telemetry.service import EventIn
from ..util import DomainError, digest, new_id, plural, utcnow
from . import inventory

ONLINE = timedelta(seconds=90)
SILENT = timedelta(minutes=3)
ENROLL_TTL = timedelta(minutes=30)
MAX_FILES = 4000


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def is_online(sensor: Sensor) -> bool:
    return not sensor.revoked and sensor.last_seen is not None and sensor.last_seen > utcnow() - ONLINE


# ---- enrolment ------------------------------------------------------------------------------------

def _new_code(sensor: Sensor) -> str:
    code = secrets.token_urlsafe(15).lstrip("-") or secrets.token_hex(10)  # a leading dash would read as an option
    sensor.enroll_hash, sensor.enroll_expires_at = token_hash(code), utcnow() + ENROLL_TTL
    return code


def add_computer(db: Session, actor: Actor, name: str, owner: str) -> tuple[Sensor, str]:
    asset = Asset(id=new_id("asset"), workspace_id=actor.workspace_id, name=name, asset_type="computer", owner=owner,
                  environment="host", criticality="high", health="unknown", tags=["real"], fixture_ids=[], posture={},
                  description="A real computer reporting through the AegisAI sensor.", created_at=utcnow())
    db.add(asset)
    db.flush()
    sensor = Sensor(id=new_id("sen"), workspace_id=actor.workspace_id, asset_id=asset.id, folders=[], sources={},
                    created_by=actor.name, created_at=utcnow())
    code = _new_code(sensor)
    db.add(sensor)
    db.flush()
    record(db, actor, "sensor.created", "sensor", sensor.id, details={"asset": asset.id, "name": name})
    return sensor, code


def renew_code(db: Session, actor: Actor, sensor: Sensor) -> str:
    """A new code replaces the old key once it is used, for example after moving to a new disk."""
    code = _new_code(sensor)
    record(db, actor, "sensor.code_renewed", "sensor", sensor.id)
    return code


def enroll(db: Session, code: str, platform: str, version: str) -> str:
    sensor = db.scalar(select(Sensor).where(Sensor.enroll_hash == token_hash(code)).with_for_update())
    if sensor is None or sensor.enroll_expires_at is None or sensor.enroll_expires_at < utcnow():
        raise DomainError(401, "bad_code", "That code is wrong, already used or expired. Create a new one under My systems.")
    key = secrets.token_urlsafe(32)
    sensor.key_hash, sensor.enroll_hash, sensor.enroll_expires_at = token_hash(key), None, None
    sensor.revoked, sensor.platform, sensor.version, sensor.last_seen = False, platform, version, utcnow()
    who = Actor(f"sensor:{sensor.id}", "sensor", sensor.workspace_id)
    record(db, who, "sensor.enrolled", "sensor", sensor.id, details={"platform": platform})
    asset = db.get(Asset, sensor.asset_id)
    activity(db, sensor.workspace_id, "sensor", f"{asset.name if asset else 'A computer'} is connected")
    return key


# ---- reports from the sensor ------------------------------------------------------------------------

class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform: str = Field(max_length=40)
    version: str = Field(max_length=20)
    folders: list[str] = Field(max_length=50)
    allow_restore: bool
    autostart: bool = False  # sensors before 1.2 do not say
    sources: dict[str, str] = Field(max_length=5)


class SignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=4, max_length=80)
    at: AwareDatetime
    user: str = Field(max_length=200)
    source_ip: str = Field(max_length=64)
    service: str = Field(max_length=40)
    method: str = Field(max_length=40)
    known_user: bool
    outcome: str = Field(pattern="^(success|failure)$")


class FileReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=1000)
    sha256: str | None = Field(pattern="^[0-9a-f]{64}$")
    size: int = Field(ge=0)
    restorable: bool


def heartbeat(db: Session, sensor: Sensor, body: Heartbeat) -> None:
    who = Actor(f"sensor:{sensor.id}", "sensor", sensor.workspace_id)
    before = {"folders": sensor.folders, "allow_restore": sensor.allow_restore}
    after = {"folders": body.folders, "allow_restore": body.allow_restore}
    if before != after:
        record(db, who, "sensor.settings", "sensor", sensor.id, details={"before": before, "after": after})
    for name, value in body.model_dump().items():
        setattr(sensor, name, value)
    if sensor.silent_since:
        gone = plural(max(1, round((utcnow() - sensor.silent_since).total_seconds() / 60)), "minute")
        activity(db, sensor.workspace_id, "sensor", f"{_name(db, sensor)} answers again after {gone} of silence")
    sensor.stopped_at = sensor.silent_since = None
    if before["folders"] != body.folders:
        # A folder that is no longer watched is not a deleted folder.
        for f in db.scalars(select(HostFile).where(HostFile.sensor_id == sensor.id)):
            if not any(f.path.startswith((d.rstrip("/\\") + "/", d.rstrip("/\\") + "\\")) for d in body.folders):
                db.delete(f)
    refresh_health(db, sensor)


def _name(db: Session, sensor: Sensor) -> str:
    asset = db.get(Asset, sensor.asset_id)
    return asset.name if asset else "A computer"


def goodbye(db: Session, sensor: Sensor) -> None:
    """Its owner closed it. Without this message, silence would look the same as someone switching the sensor off."""
    sensor.stopped_at = utcnow()
    record(db, Actor(f"sensor:{sensor.id}", "sensor", sensor.workspace_id), "sensor.stopped", "sensor", sensor.id)
    activity(db, sensor.workspace_id, "sensor", f"The sensor on {_name(db, sensor)} was closed. That computer is not watched until it starts again")


def notice_silence(db: Session, sensor: Sensor) -> None:
    if sensor.revoked or sensor.stopped_at or sensor.silent_since or sensor.last_seen is None or sensor.last_seen > utcnow() - SILENT:
        return
    sensor.silent_since = sensor.last_seen
    record(db, Actor("worker", "system", sensor.workspace_id), "sensor.silent", "sensor", sensor.id)
    activity(db, sensor.workspace_id, "sensor", f"{_name(db, sensor)} went silent without saying goodbye. A closed laptop looks like this, and so does someone ending the sensor")


def account_id(sensor: Sensor, user: str) -> str:
    return "acct-" + digest([sensor.asset_id, user.lower()])[:20]


def signin_events(db: Session, sensor: Sensor, items: list[SignIn]) -> list[EventIn]:
    """Names an attacker merely guessed are kept in the event, never registered as accounts."""
    oldest = utcnow() - timedelta(days=89)
    known = set(db.scalars(select(Identity.id).where(Identity.workspace_id == sensor.workspace_id)))
    out = []
    for i in items:
        if i.at < oldest or i.at > utcnow() + timedelta(minutes=4):
            continue
        who = account_id(sensor, i.user)
        if who not in known and i.known_user and len(known) < 500:
            db.add(Identity(id=who, workspace_id=sensor.workspace_id, name=i.user, kind="person", permissions=[]))
            known.add(who)
        out.append(EventIn(
            source=sensor.id, source_event_id=i.id, source_type="observed_host", timestamp=i.at, asset_id=sensor.asset_id,
            identity_id=who if who in known else None, event_type="auth", action="login", outcome=i.outcome,  # type: ignore[arg-type]
            fields={"account": i.user, "source_ip": i.source_ip, "service": i.service, "method": i.method}))
    db.flush()
    return out


def file_events(db: Session, sensor: Sensor, items: list[FileReport], first: bool, last: bool, truncated: bool) -> list[EventIn]:
    now = utcnow()
    if first:
        sensor.scanned_at = now
    files = {f.path: f for f in db.scalars(select(HostFile).where(HostFile.sensor_id == sensor.id))}
    approved_before = any(f.baseline_id for f in files.values())
    seen = {i.path for i in items}
    reports = list(items)
    if last and not truncated and sensor.scanned_at:
        # Gone while the sensor was off: known here, but not found by the full scan it does at start.
        reports += [FileReport(path=f.path, sha256=None, size=0, restorable=False) for f in files.values()
                    if f.path not in seen and f.observed_at < sensor.scanned_at and f.live_hash]
    out = []
    for item in reports:
        f, old = files.get(item.path), None
        if f is None:
            if item.sha256 is None or len(files) >= MAX_FILES:
                continue
            f = HostFile(id=f"file-{secrets.token_hex(12)}", workspace_id=sensor.workspace_id, sensor_id=sensor.id,
                         asset_id=sensor.asset_id, path=item.path, observed_at=now)
            db.add(f)
            files[item.path] = f
            is_new = True
        else:
            old, is_new = f.live_hash, False
        f.live_hash, f.size, f.restorable, f.observed_at = item.sha256, item.size, item.restorable, now
        change = ""
        if f.baseline_id is None:
            change = "created" if is_new and approved_before else ""
        elif old != item.sha256 or is_new:
            change = "restored" if item.sha256 == f.approved_hash else "deleted" if item.sha256 is None else "modified"
        if change:
            outcome = {"created": "success", "restored": "match"}.get(change, "mismatch")
            out.append(EventIn(
                source=sensor.id, source_event_id=f"{f.id}:{(item.sha256 or 'gone')[:16]}:{int(now.timestamp() * 1000)}",
                source_type="observed_host", timestamp=now, asset_id=sensor.asset_id, event_type="integrity",
                action=change, outcome=outcome,  # type: ignore[arg-type]
                fields={"resource": f.id, "path": f.path, "approved_hash": f.approved_hash, "observed_hash": item.sha256}))
    db.flush()
    refresh_health(db, sensor)
    return out


# ---- approved versions -----------------------------------------------------------------------------

def approve_files(db: Session, actor: Actor, sensor: Sensor, file_ids: list[str] | None, reason: str,
                  expected: dict[str, str | None] | None = None) -> int:
    """A person accepts what is on disk as the known-good version. `expected` pins the hashes they reviewed."""
    stmt = select(HostFile).where(HostFile.sensor_id == sensor.id).with_for_update()
    if file_ids is not None:
        stmt = stmt.where(HostFile.id.in_(file_ids))
    asset, changed = db.get(Asset, sensor.asset_id), []
    for f in db.scalars(stmt):
        if expected is not None and expected.get(f.id, f.live_hash) != f.live_hash:
            raise DomainError(409, "file_changed", f"{f.path} changed again after you reviewed it. Look at it once more.")
        if f.live_hash == f.approved_hash and f.baseline_id:
            continue
        if f.live_hash is None:  # accepted as deleted
            changed.append({"path": f.path, "hash": None})
            db.delete(f)
            continue
        version = (db.scalar(select(func.max(Baseline.version)).where(Baseline.asset_id == sensor.asset_id, Baseline.fixture_id == f.id)) or 0) + 1
        base = Baseline(id=f"base-{secrets.token_hex(12)}", workspace_id=sensor.workspace_id, asset_id=sensor.asset_id, fixture_id=f.id,
                        content_hash=f.live_hash, version=version, approved_by=actor.name,
                        details={"file": f.path, "kind": "hostfile", "restorable": f.restorable}, created_at=utcnow())
        db.add(base)
        db.flush()
        f.baseline_id, f.approved_hash = base.id, base.content_hash
        changed.append({"path": f.path, "hash": f.live_hash})
    db.flush()
    record(db, actor, "files.approved", "sensor", sensor.id, reason=reason, details={"count": len(changed), "files": changed[:100]})
    if changed:
        activity(db, sensor.workspace_id, "baseline", f"{actor.name} approved {plural(len(changed), 'file')} on {asset.name if asset else 'a computer'}")
    refresh_health(db, sensor)
    return len(changed)


def approved_hashes(db: Session, sensor: Sensor) -> list[str]:
    return list(db.scalars(select(HostFile.approved_hash).where(HostFile.sensor_id == sensor.id, HostFile.approved_hash.is_not(None)).distinct()))


def counts(db: Session, sensor: Sensor) -> dict[str, int]:
    rows = list(db.execute(select(HostFile.baseline_id, HostFile.approved_hash, HostFile.live_hash).where(HostFile.sensor_id == sensor.id)))
    return {"files": len(rows), "approved": sum(b is not None and a == h for b, a, h in rows),
            "changed": sum(b is not None and a != h for b, a, h in rows), "new": sum(b is None for b, _, _ in rows)}


def refresh_health(db: Session, sensor: Sensor) -> None:
    db.flush()
    asset, c = db.get(Asset, sensor.asset_id), counts(db, sensor)
    if asset:
        asset.last_seen = sensor.last_seen or asset.last_seen
        asset.health = "unknown" if not is_online(sensor) else "degraded" if c["changed"] or inventory.view(sensor)["new"] else "healthy"


@cache
def newest_sensor() -> str:
    """The version of the sensor file that comes with this AegisAI."""
    path = get_settings().sensor_dir / "aegis_sensor.py"
    found = re.search(r'^VERSION = "([\d.]+)"', path.read_text(encoding="utf-8"), re.MULTILINE) if path.is_file() else None
    return found[1] if found else ""


def _update(sensor: Sensor) -> str | None:
    """The newer version, when a computer still runs an old sensor. What the sensor says about itself is only compared, never trusted."""
    def number(text: str) -> list[int]:
        return [int(n) for n in re.findall(r"\d{1,6}", text)]
    return newest_sensor() if sensor.version and number(sensor.version) < number(newest_sensor()) else None


def view(db: Session, sensor: Sensor) -> dict[str, Any]:
    asset = db.get(Asset, sensor.asset_id)
    state = "revoked" if sensor.revoked else "waiting" if sensor.key_hash is None else "online" if is_online(sensor) else "offline"
    stamp: datetime | None = sensor.last_seen
    return {"id": sensor.id, "asset_id": sensor.asset_id, "name": asset.name if asset else "", "state": state, "platform": sensor.platform,
            "version": sensor.version, "update": _update(sensor), "folders": sensor.folders, "allow_restore": sensor.allow_restore, "autostart": sensor.autostart,
            "stopped_at": sensor.stopped_at.isoformat() if sensor.stopped_at else None, "silent_since": sensor.silent_since.isoformat() if sensor.silent_since else None, "sources": sensor.sources,
            "last_seen": stamp.isoformat() if stamp else None, "health": asset.health if asset else "unknown", "counts": counts(db, sensor),
            "inventory": {k: v for k, v in inventory.view(sensor).items() if k != "items"}, "tried": _tried(db, sensor)}


def _tried(db: Session, sensor: Sensor) -> dict[str, Any] | None:
    """The changed file that went all the way to a proven repair, or else the latest one. Shown as the last step of setting a computer up."""
    mine = (Incident.workspace_id == sensor.workspace_id, Incident.incident_type == "host_file_change", Incident.asset_ids.contains([sensor.asset_id]))
    found = db.scalar(select(Incident).where(*mine, Incident.status == "RESOLVED").order_by(Incident.created_at.desc()).limit(1)) or \
        db.scalar(select(Incident).where(*mine).order_by(Incident.created_at.desc()).limit(1))
    return {"id": found.id, "ref": f"INC-{found.number:04d}", "status": found.status} if found else None
