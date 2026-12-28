"""Idempotent setup: workspace, demo users, lab inventory, baselines, policy, runbooks, model."""

from __future__ import annotations

import logging
import random
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit.service import record, system_actor
from .auth.sealed import MARK, seal
from .auth.service import hasher
from .config import get_settings
from .db import session_factory
from .detection import anomaly
from .detection.dataset import generate
from .lab_client import LabClient
from .models import (
    Asset,
    Baseline,
    Event,
    Identity,
    Membership,
    ModelRecord,
    Policy,
    User,
    Workspace,
)
from .plans.catalog import LAB_ACTIONS
from .policies.gateway import DEFAULT_POLICY, HOST_POLICY
from .recovery.service import sync_lab_state
from .recovery.verifier import SCRIPT
from .retrieval.service import sync_runbooks
from .telemetry.service import EventIn, ingest
from .util import new_id, utcnow

log = logging.getLogger("aegis.seed")
WORKSPACE = "ws-lab"
LIVE_WORKSPACE = "ws-live"

ASSETS = [
    ("asset-portal", "Sample portal", "web application", "Platform team", "critical", ["cfg-portal"], ["web", "config"],
     "Mock staff portal. Reads its configuration from a real file in the lab volume."),
    ("asset-identity", "Lab identity service", "identity provider", "Security team", "high", [], ["identity"],
     "Holds the fictional test accounts and their sessions."),
    ("asset-documents", "Document store", "file service", "Finance team", "high", ["doc-payroll", "doc-handbook", "doc-contracts", "doc-clients", "doc-invoices"], ["files"],
     "Synthetic documents with real access lists and checksums."),
    ("asset-checkout", "Checkout page", "web page", "Shop team", "critical", ["web-checkout"], ["web", "payments"],
     "The payment page of a pretend shop. It takes no real payments."),
    ("asset-helpdesk", "Help-desk inbox", "ticketing", "Support team", "medium", [], ["untrusted-input"],
     "Receives free text from users. Everything in it is treated as untrusted."),
]
IDENTITIES = [
    ("acct-mara", "Mara Ellison", "person"),
    ("acct-devin", "Devin Okafor", "person"),
    ("acct-imani", "Imani Castell", "person"),
    ("acct-svc-report", "Reporting service", "service"),
    ("acct-noor", "Noor Haddad", "person"),
    ("acct-lena", "Lena Park", "person"),
    ("acct-theo", "Theo Lindqvist", "person"),
    ("acct-priya", "Priya Raman", "person"),
]
DEMO_USERS = [("viewer", "Vera Viewer"), ("analyst", "Ana Analyst"), ("responder", "Remy Responder"), ("admin", "Ada Admin")]


def seed(db: Session) -> None:
    cfg = get_settings()
    if db.get(Workspace, WORKSPACE) is None:
        db.add(Workspace(id=WORKSPACE, name="Northwind sample lab", is_lab=True))
        db.flush()
        db.add(Policy(id=new_id("pol"), workspace_id=WORKSPACE, version=1, active=True, settings=DEFAULT_POLICY,
                      changed_by="setup", reason="Initial policy", created_at=utcnow()))
        _inventory(db)
        _background(db)
        record(db, system_actor("setup", WORKSPACE), "workspace.created", "workspace", WORKSPACE)
    else:
        _inventory(db)
        _policy_update(db)
    if db.get(Workspace, LIVE_WORKSPACE) is None:
        db.add(Workspace(id=LIVE_WORKSPACE, name="My systems", is_lab=False))
        db.flush()
        db.add(Policy(id=new_id("pol"), workspace_id=LIVE_WORKSPACE, version=1, active=True, settings=HOST_POLICY,
                      changed_by="setup", reason="Initial policy", created_at=utcnow()))
        record(db, system_actor("setup", LIVE_WORKSPACE), "workspace.created", "workspace", LIVE_WORKSPACE)
        # Accounts from before this workspace existed keep the role they have in the lab.
        for old in db.scalars(select(Membership).where(Membership.workspace_id == WORKSPACE)):
            db.add(Membership(user_id=old.user_id, workspace_id=LIVE_WORKSPACE, role=old.role))
        db.flush()
    if cfg.demo_mode:
        if len(cfg.demo_password) < 10:
            raise SystemExit("AEGIS_DEMO_MODE needs AEGIS_DEMO_PASSWORD with at least 10 characters")
        for role, name in DEMO_USERS:
            email = f"{role}@aegis.local"
            if db.scalar(select(User).where(User.email == email)) is None:
                user = User(id=new_id("usr"), email=email, name=name, password_hash=hasher.hash(cfg.demo_password))
                db.add(user)
                db.flush()
                for workspace in (WORKSPACE, LIVE_WORKSPACE):
                    db.add(Membership(user_id=user.id, workspace_id=workspace, role=role))
    for user in db.scalars(select(User).where(User.totp_secret.is_not(None))):
        if user.totp_secret and not user.totp_secret.startswith(MARK):  # from before these keys were encrypted
            user.totp_secret = seal(user.totp_secret)
    sync_runbooks(db, cfg.knowledge_dir)
    if anomaly.load() is None:
        log.info("training the anomaly model")
        anomaly.train()
    loaded = anomaly.load()
    if loaded:
        manifest = loaded[1]
        if db.scalar(select(ModelRecord).where(ModelRecord.artifact_hash == manifest["sha256"])) is None:
            db.add(ModelRecord(id=new_id("mdl"), name=manifest["name"], version=manifest["version"],
                               artifact_hash=manifest["sha256"], config=manifest["config"], manifest=manifest,
                               created_at=utcnow()))
    sync_lab_state(db, WORKSPACE)
    db.commit()


def _inventory(db: Session) -> None:
    """The lab's systems, people and known-good files. An older setup gets what this version added; nothing is taken away."""
    for aid, name, kind, owner, crit, fixtures, tags, text in ASSETS:
        asset = db.get(Asset, aid)
        if asset is None:
            db.add(Asset(id=aid, workspace_id=WORKSPACE, name=name, asset_type=kind, owner=owner, criticality=crit,
                         fixture_ids=fixtures, tags=tags, description=text, created_at=utcnow()))
        elif asset.fixture_ids != fixtures:
            asset.fixture_ids, asset.description = fixtures, text
    state = LabClient().state()
    permitted = {i: sorted(f for f, who in state["approved_acl"].items() if i in who) for i, *_ in IDENTITIES}
    for iid, name, kind in IDENTITIES:
        identity = db.get(Identity, iid)
        if identity is None:
            db.add(Identity(id=iid, workspace_id=WORKSPACE, name=name, kind=kind, permissions=permitted[iid]))
        elif identity.permissions != permitted[iid]:
            identity.permissions = permitted[iid]
    db.flush()
    home = {f: a[0] for a in ASSETS for f in a[5]}
    for fixture, file in state["files"].items():
        details = {"file": file["file"], "kind": file["kind"]}
        if fixture in state["approved_acl"]:
            details["approved_accounts"] = sorted(state["approved_acl"][fixture])
        if file["kind"] == "page":
            details["scripts"] = SCRIPT.findall(file["approved_content"])
        base = db.get(Baseline, file["baseline_id"])
        if base is None:  # known-good hashes come from the lab's read-only approved copies
            db.add(Baseline(id=file["baseline_id"], workspace_id=WORKSPACE, asset_id=home[fixture], fixture_id=fixture,
                            content_hash=file["approved_hash"], version=1, approved_by="Lab setup", details=details,
                            created_at=utcnow()))
        elif base.details != details:
            base.details = details
    db.flush()


def _policy_update(db: Session) -> None:
    """Older setups never decided about an action that did not exist yet. It is switched on as a new, visible policy version."""
    versions = list(db.scalars(select(Policy).where(Policy.workspace_id == WORKSPACE).order_by(Policy.version)))
    fresh = [a for a in LAB_ACTIONS if not any(a in v.settings["enabled_actions"] for v in versions)]
    old = next(v for v in versions if v.active)
    if not fresh:
        return
    old.active = False
    db.flush()
    limit = max(old.settings["max_actions_per_plan"], DEFAULT_POLICY["max_actions_per_plan"])
    db.add(Policy(id=new_id("pol"), workspace_id=WORKSPACE, version=versions[-1].version + 1, active=True, changed_by="setup", created_at=utcnow(),
                  settings={**old.settings, "enabled_actions": sorted([*old.settings["enabled_actions"], *fresh]), "max_actions_per_plan": limit},
                  reason="Update: new lab attacks need one more repair and longer plans"))
    record(db, system_actor("setup", WORKSPACE), "policy.changed", "workspace", WORKSPACE, details={"added": fresh, "max_actions_per_plan": limit})
    db.flush()


def _background(db: Session) -> None:
    """A week of ordinary synthetic activity, so charts start with labeled data instead of nothing."""
    people = {f"person-{i:02d}": iid for i, (iid, *_rest) in enumerate(IDENTITIES)}
    now, rng = utcnow(), random.Random(3)
    start = (now - timedelta(days=7)).replace(hour=0, minute=0, second=0, microsecond=0)
    items: list[EventIn] = []
    for w in generate(seed=21, days=8, identities=len(people), per_day=6, abnormal_rate=0, start=start):
        for e in w.events:
            if e.timestamp >= now - timedelta(minutes=15):
                continue
            items.append(EventIn(
                source="background-generator", source_event_id=f"bg-{len(items):05d}-{rng.getrandbits(32):08x}",
                source_type="synthetic", timestamp=e.timestamp, identity_id=people[e.identity], event_type=e.event_type,  # type: ignore[arg-type]
                asset_id="asset-identity" if e.event_type == "auth" else "asset-documents", action=e.action,
                outcome=e.outcome, fields=dict(e.fields)))  # type: ignore[arg-type]
    ingest(db, WORKSPACE, items)
    db.query(Event).filter(Event.source == "background-generator").update({"received_at": Event.timestamp})


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    with session_factory()() as db:
        seed(db)
    log.info("seed complete")


if __name__ == "__main__":
    main()
