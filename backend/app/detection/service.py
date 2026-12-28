"""Turns new events into detections, and correlated detections into incidents."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, text, true
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..ai.injection import THRESHOLD, inspect_text
from ..alerts import service as alerts
from ..audit.service import activity, record, system_actor
from ..hosts.channel import is_lab
from ..hunting import service as hunting
from ..incidents.state import ACTIVE
from ..models import Asset, Baseline, Detection, Event, Identity, Incident, IncidentEvidence, Relationship
from ..policies.gateway import scope_entry
from ..util import digest, new_id, plural, utcnow
from . import anomaly, host, patterns
from .features import LABELS, WINDOW, auth_rule, denied_rule, split_windows, window_features

RULES_VERSION = "rules-3"
SECURITY_FIELDS = {"require_mfa", "audit_logging", "allowed_origins", "debug"}


def _detection(db: Session, **kw: Any) -> Detection:
    row = Detection(id=new_id("det"), created_at=utcnow(), **kw)
    db.add(row)
    return row


def detect(db: Session, workspace_id: str, events: list[Event]) -> list[Detection]:
    lab = is_lab(db, workspace_id)
    built_in = _lab_rules(db, workspace_id, events) if lab else host.detect(db, workspace_id, events)
    return built_in + hunting.detect(db, workspace_id, events, lab)


def _lab_rules(db: Session, workspace_id: str, events: list[Event]) -> list[Detection]:
    base: dict[str, Any] = {"workspace_id": workspace_id}
    found = _patterns(db, workspace_id, events, base)
    explained = {i for d in found for i in d.event_ids}  # one scrambled file among many is part of that story, not a story of its own

    for event in events:
        common = {**base, "asset_id": event.asset_id, "identity_id": event.identity_id,
                  "lab_run_id": event.lab_run_id, "event_ids": [event.id]}
        resource = event.fields.get("resource")
        if event.event_type == "integrity" and event.outcome == "mismatch":
            if event.id in explained:
                continue
            is_config = str(resource).startswith("cfg-")
            found.append(_detection(
                db, **common, kind="rule", detector="R-CFG-01" if is_config else "R-FILE-02",
                detector_version=RULES_VERSION, incident_type="config_drift" if is_config else "file_tamper",
                title="Configuration differs from approved baseline" if is_config
                else "Protected document differs from approved copy",
                explanation={"why": "Observed SHA-256 does not equal the registered baseline hash.",
                             "changes": event.fields.get("changes", [])}))
        elif event.event_type == "file_access" and event.outcome == "success" and event.identity_id:
            baseline = _document_baseline(db, workspace_id, resource)
            allowed = baseline.details.get("approved_accounts") if baseline else None
            if allowed is not None and event.identity_id not in allowed:
                found.append(_detection(
                    db, **common, kind="rule", detector="R-FILE-01", detector_version=RULES_VERSION,
                    incident_type="file_tamper", title="Protected document used by an unapproved account",
                    explanation={"why": f"{event.identity_id} is not on the approved access list for {resource}."}))
        elif event.event_type == "artifact":
            verdict = inspect_text(str(event.fields.get("artifact_text", "")))
            if verdict["flagged"]:
                found.append(_detection(
                    db, **common, kind="classifier", detector="C-INJECT-01", detector_version=verdict["version"],
                    incident_type="agent_injection", title="Text in an artifact tries to instruct the AI agent",
                    score=verdict["score"], threshold=THRESHOLD,
                    explanation={"why": "The text classifier rates this content as instruction-like."}))

    found += _behavioural(db, workspace_id, events, base)
    db.flush()
    return found


def _patterns(db: Session, workspace_id: str, events: list[Event], base: dict[str, Any]) -> list[Detection]:
    """Rules that need several events. Each lab run is judged on its own events."""
    found: list[Detection] = []
    runs: dict[str | None, list[Event]] = defaultdict(list)
    for event in events:
        runs[event.lab_run_id].append(event)
    for run_id, fresh in runs.items():
        new = {e.id for e in fresh}
        near = list(db.scalars(select(Event).where(
            Event.workspace_id == workspace_id, Event.lab_run_id == run_id if run_id else Event.lab_run_id.is_(None),
            Event.timestamp > min(e.timestamp for e in fresh) - patterns.REACH, Event.timestamp <= max(e.timestamp for e in fresh))
            .order_by(Event.timestamp, Event.id)))
        for detector, (look, incident_type, title, asset) in patterns.RULES.items():
            for hit in look(near):
                if new.isdisjoint(e.id for e in hit.events):
                    continue  # already reported when those events arrived
                found.append(_detection(
                    db, **base, asset_id=asset, identity_id=hit.identity, lab_run_id=run_id, event_ids=[e.id for e in hit.events],
                    kind="rule", detector=detector, detector_version=RULES_VERSION, incident_type=incident_type, title=title,
                    explanation={"why": hit.why, **hit.facts}))
    return found


def _behavioural(db: Session, workspace_id: str, events: list[Event], base: dict[str, Any]) -> list[Detection]:
    found: list[Detection] = []
    by_identity: dict[tuple[str, str | None], list[Event]] = defaultdict(list)
    for event in events:
        if event.identity_id and event.event_type in ("auth", "file_access") and event.action != "mfa_prompt":
            by_identity[(event.identity_id, event.lab_run_id)].append(event)
    for (identity_id, run_id), own in by_identity.items():
        end = max(e.timestamp for e in own)
        # A lab run is scored on its own events, so back-to-back demo runs do not contaminate each other.
        near = list(db.scalars(select(Event).where(
            Event.workspace_id == workspace_id, Event.identity_id == identity_id,
            Event.lab_run_id == run_id if run_id else Event.lab_run_id.is_(None),
            Event.event_type.in_(["auth", "file_access"]), Event.action != "mfa_prompt",
            Event.timestamp > min(e.timestamp for e in own) - WINDOW, Event.timestamp <= end).order_by(Event.timestamp, Event.id)))
        window = [e for e in near if e.timestamp > end - WINDOW]
        prior = db.scalar(select(func.max(Event.timestamp)).where(
            Event.workspace_id == workspace_id, Event.identity_id == identity_id,
            Event.timestamp < near[0].timestamp))
        if len(near) > len(window):  # events that arrive together can cover hours: judge the busiest 10 minutes, wherever they are
            window = _busiest(near)
        earlier = [e.timestamp for e in near if e.timestamp < window[0].timestamp]
        features = window_features(window, earlier[-1] if earlier else prior)
        ids = [e.id for e in window]
        common = {**base, "identity_id": identity_id, "lab_run_id": run_id, "event_ids": ids}
        if auth_rule(features):
            found.append(_detection(
                db, **common, asset_id="asset-identity", kind="rule", detector="R-AUTH-01",
                detector_version=RULES_VERSION, incident_type="account_compromise",
                title="Many failed sign-ins followed by success",
                explanation={"why": f"{int(features[0])} failures then {plural(int(features[1]), 'success', 'successes')} within 10 minutes."}))
        if denied_rule(features):
            found.append(_detection(
                db, **common, asset_id="asset-documents", kind="rule", detector="R-ACCESS-01",
                detector_version=RULES_VERSION, incident_type=None, title="Repeated denied document requests",
                explanation={"why": f"{int(features[5])} denied requests within 10 minutes."}))
        result = anomaly.score(features)
        if result and result["is_anomalous"]:
            top = result["contributions"][0]["feature"] if result["contributions"] else None
            found.append(_detection(
                db, **common, asset_id=window[-1].asset_id, kind="anomaly", detector="M-IFOREST-01",
                detector_version=result["version"], incident_type=None, score=result["score"],
                threshold=result["threshold"], title="Activity is unusual for a normal 10-minute window",
                explanation={"why": f"Mostly driven by {LABELS[top]}." if top else "Combination of features.",
                             "contributions": result["contributions"],
                             "note": "An anomaly score is not a probability of compromise."}))
    return found


def _busiest(events: list[Event]) -> list[Event]:
    """The 10 minutes that say the most: first one that trips a rule, else the one with the most events."""
    windows = [[e for e in events[: i + 1] if e.timestamp > last.timestamp - WINDOW] for i, last in enumerate(events)]
    for trips in (auth_rule, denied_rule):
        hits = [w for w in windows if trips(window_features(w, None))]
        if hits:
            return max(hits, key=len)
    return max(split_windows(events), key=len)  # type: ignore[return-value, arg-type]


def _document_baseline(db: Session, workspace_id: str, fixture_id: Any) -> Baseline | None:
    if not isinstance(fixture_id, str):
        return None
    return db.scalar(select(Baseline).where(
        Baseline.workspace_id == workspace_id, Baseline.fixture_id == fixture_id))


# ---- correlation -------------------------------------------------------------------------

TITLES = {
    "account_compromise": "Suspicious sign-in pattern on {who}",
    "config_drift": "Portal configuration drifted from its approved baseline",
    "file_tamper": "Protected document accessed and altered",
    "agent_injection": "Help-desk ticket tries to hijack the AI analyst",
    "password_spray": "One password tried on everyone: {who} was the one that opened",
    "mfa_fatigue": "{who} was worn down into accepting a sign-in",
    "session_theft": "Stolen session: {who} is in two places at once",
    "rogue_account": "An account nobody asked for: {who}",
    "ransomware": "Documents are being scrambled in the document store",
    "data_theft": "Company documents sent to an unknown address",
    "web_skimmer": "The payment page is sending card numbers somewhere else",
    **host.TITLES,
}


ABOUT_ONE_ACCOUNT = {"account_compromise", "host_account_compromise", "password_spray", "mfa_fatigue", "session_theft", "rogue_account", "data_theft"}


def correlate(db: Session, workspace_id: str, detections: list[Detection], mode: str) -> list[Incident]:
    """Group by incident type, subject and lab run (or a one-hour window without a run)."""
    touched: dict[str, Incident] = {}
    lab = is_lab(db, workspace_id)
    for det in (d for d in detections if d.incident_type):
        subject = det.identity_id if det.incident_type in ABOUT_ONE_ACCOUNT and det.identity_id else det.asset_id
        if det.incident_type == "rule_match":  # each rule and each thing it counts is its own case
            subject = f"{det.detector}:{digest(det.explanation['subject'])[:24]}"
        key = f"{det.incident_type}:{subject}:{det.lab_run_id or 'live'}"
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": key})
        incident = db.scalar(select(Incident).where(
            Incident.workspace_id == workspace_id, Incident.correlation_key == key,
            Incident.status.in_(ACTIVE), Incident.created_at > utcnow() - timedelta(hours=1) if lab else true())
            .order_by(Incident.number.desc()).limit(1))
        if incident is None and det.incident_type in ("login_attack", "rule_match") and _snoozed(db, workspace_id, key):
            continue
        if incident is None:
            incident = _open_incident(db, workspace_id, det, key, mode)
        touched[incident.id] = incident
        _attach(db, incident, det)
    # Supporting signals join an incident about the same identity and run; alone they stay in the queue.
    for det in (d for d in detections if not d.incident_type):
        for incident in touched.values():
            if det.lab_run_id == incident.lab_run_id and (
                det.identity_id in incident.identity_ids or _shares_events(db, incident, det)):
                _attach(db, incident, det)
    for incident in touched.values():
        _refresh(db, incident)
        alerts.consider(db, incident, lab)
    db.flush()
    return list(touched.values())


def _snoozed(db: Session, workspace_id: str, key: str) -> bool:
    """Some things go on for weeks. After someone dismisses one, stay quiet about it for a day."""
    return db.scalar(select(Incident.id).where(
        Incident.workspace_id == workspace_id, Incident.correlation_key == key, Incident.status == "DISMISSED",
        Incident.updated_at > utcnow() - timedelta(days=1)).limit(1)) is not None


def _shares_events(db: Session, incident: Incident, det: Detection) -> bool:
    return db.scalar(select(IncidentEvidence.id).where(
        IncidentEvidence.incident_id == incident.id, IncidentEvidence.ref_id.in_(det.event_ids)).limit(1)) is not None


def _open_incident(db: Session, workspace_id: str, det: Detection, key: str, mode: str) -> Incident:
    db.execute(text("SELECT pg_advisory_xact_lock(727002)"))
    number = (db.scalar(select(func.max(Incident.number)).where(Incident.workspace_id == workspace_id)) or 0) + 1
    first = db.scalars(select(Event).where(Event.id.in_(det.event_ids)).order_by(Event.timestamp)).first()
    who = db.get(Identity, det.identity_id) if det.identity_id else None
    asset, now = db.get(Asset, det.asset_id), utcnow()
    incident = Incident(
        id=new_id("inc"), number=number, workspace_id=workspace_id,
        title=TITLES[det.incident_type or ""].format(
            who=who.name if who else "an account", asset=asset.name if asset else "a system", rule=det.title)[:200],
        incident_type=det.incident_type or "", severity="medium", mode=mode,
        source_type=first.source_type if first else "synthetic", correlation_key=key, asset_ids=[],
        identity_ids=[], task_scope=[], lab_run_id=det.lab_run_id,
        first_event_at=first.timestamp if first else now, created_at=now, updated_at=now, notes=[])
    db.add(incident)
    db.flush()
    actor = system_actor("detector", workspace_id)
    record(db, actor, "incident.created", "incident", incident.id, reason=det.title,
           correlation_id=det.lab_run_id or "", details={"detector": det.detector, "mode": mode})
    activity(db, workspace_id, "incident.created", f"INC-{number:04d} opened: {incident.title}", incident.id,
             det.lab_run_id, severity=incident.severity)
    return incident


def _attach(db: Session, incident: Incident, det: Detection) -> None:
    refs = [("detection", det.id, det.title)] + [("event", e, "") for e in det.event_ids]
    for ref_type, ref_id, note in refs:
        db.execute(insert(IncidentEvidence).values(
            incident_id=incident.id, ref_type=ref_type, ref_id=ref_id, note=note, at=utcnow()
        ).on_conflict_do_nothing())


def incident_events(db: Session, incident_id: str) -> list[Event]:
    return list(db.scalars(
        select(Event).join(IncidentEvidence, IncidentEvidence.ref_id == Event.id)
        .where(IncidentEvidence.incident_id == incident_id, IncidentEvidence.ref_type == "event")
        .order_by(Event.timestamp, Event.id)))


def incident_detections(db: Session, incident_id: str) -> list[Detection]:
    return list(db.scalars(
        select(Detection).join(IncidentEvidence, IncidentEvidence.ref_id == Detection.id)
        .where(IncidentEvidence.incident_id == incident_id, IncidentEvidence.ref_type == "detection")
        .order_by(Detection.created_at, Detection.id)))


def _refresh(db: Session, incident: Incident) -> None:
    """Recompute everything derived from evidence: subjects, severity, scope and graph."""
    if incident.lab_run_id:  # context from the same run on the same subject belongs in the timeline
        kinds = {"file_tamper": ["acl_change", "file_access", "integrity"], "config_drift": ["integrity"], "ransomware": ["file_access", "integrity"], "data_theft": ["file_access", "network"]}
        # One run can hold several incidents, so only what happened on this incident's own system counts.
        own = {d.asset_id for d in incident_detections(db, incident.id) if d.incident_type == incident.incident_type}
        extra = db.scalars(select(Event).where(
            Event.lab_run_id == incident.lab_run_id, Event.workspace_id == incident.workspace_id, Event.asset_id.in_(own),
            Event.event_type.in_(kinds.get(incident.incident_type, []))))
        subjects = {d.identity_id for d in incident_detections(db, incident.id) if d.incident_type == incident.incident_type}
        for event in extra:
            if (event.identity_id in subjects) if incident.incident_type in ("ransomware", "data_theft") else event.fields.get("resource") in ("doc-payroll", "cfg-portal"):
                db.execute(insert(IncidentEvidence).values(
                    incident_id=incident.id, ref_type="event", ref_id=event.id, note="", at=utcnow()
                ).on_conflict_do_nothing())
    events, detections = incident_events(db, incident.id), incident_detections(db, incident.id)
    incident.asset_ids = sorted({e.asset_id for e in events})
    incident.identity_ids = sorted({d.identity_id for d in detections if d.identity_id})
    incident.first_event_at = min(e.timestamp for e in events)
    incident.updated_at = utcnow()
    real = incident.incident_type in host.TITLES
    incident.task_scope = host.scope_for(db, incident, events) if real else _task_scope(db, incident, detections, events)
    incident.severity, incident.severity_reason, incident.impact = (host.assess if real else _assess)(db, incident, events)
    _relationships(db, incident, events)


# Incidents where one account must lose its way in, and the detector whose evidence names that account.
SHUT_OUT = {"password_spray": "R-AUTH-02", "mfa_fatigue": "R-AUTH-03", "session_theft": "R-SESS-01", "rogue_account": "R-ACCT-01", "ransomware": "R-FILE-03", "data_theft": "R-EXFIL-01"}


RESTORE_WITH = {"cfg": "LAB_RESTORE_APPROVED_CONFIG", "doc": "LAB_RESTORE_SAMPLE_FILE", "web": "LAB_RESTORE_APPROVED_PAGE"}


def _task_scope(db: Session, incident: Incident, detections: list[Detection], events: list[Event]
                ) -> list[dict[str, Any]]:
    """The only actions this incident's evidence can justify. Code decides this, never a model."""
    scope: list[dict[str, Any]] = []

    def restore(fixture: str) -> None:
        base, action = _document_baseline(db, incident.workspace_id, fixture), RESTORE_WITH.get(fixture.split("-")[0])
        if base and action:
            scope.append(scope_entry(action, fixture, {"baseline_id": base.id}))

    drifted = sorted({e.fields["resource"] for e in events
                      if e.event_type == "integrity" and e.outcome == "mismatch"})
    if incident.incident_type == "account_compromise":
        for identity in sorted({d.identity_id for d in detections if d.detector == "R-AUTH-01" and d.identity_id}):
            scope.append(scope_entry("LAB_SUSPEND_TEST_ACCOUNT", identity, {}))
            scope.append(scope_entry("LAB_REVOKE_TEST_SESSIONS", identity, {}))
    elif incident.incident_type == "config_drift":
        for fixture in drifted:
            restore(fixture)
    elif incident.incident_type == "file_tamper":
        by_id = {e.id: e for e in events}
        pairs = {(by_id[i].fields.get("resource"), d.identity_id)
                 for d in detections if d.detector == "R-FILE-01" for i in d.event_ids if i in by_id}
        for doc, who in sorted((str(d), str(i)) for d, i in pairs if d and i):
            scope.append(scope_entry("LAB_RESTRICT_SAMPLE_FILE_ACCESS", doc, {"account_id": who}))
        for fixture in drifted:
            restore(fixture)
    elif incident.incident_type in SHUT_OUT:
        main = SHUT_OUT[incident.incident_type]
        for identity in sorted({d.identity_id for d in detections if d.detector == main and d.identity_id}):
            if incident.incident_type != "session_theft":  # the owner did nothing wrong and the password is still secret
                scope.append(scope_entry("LAB_SUSPEND_TEST_ACCOUNT", identity, {}))
            scope.append(scope_entry("LAB_REVOKE_TEST_SESSIONS", identity, {}))
        for fixture in drifted if incident.incident_type == "ransomware" else []:
            restore(fixture)
    elif incident.incident_type == "web_skimmer":
        for fixture in drifted:
            restore(fixture)
    return scope


STAKES = {
    "password_spray": ("high", "An intruder is signed in with a real password.", "{tried} accounts were tried once each, so no single account showed more than a typing mistake. One of them uses the common password."),
    "mfa_fatigue": ("high", "An intruder is signed in, and the owner's phone let them in.", "The owner refused {prompts} prompts and accepted one. The password must already be known to the intruder."),
    "session_theft": ("high", "Someone else is using a session that passed every sign-in check.", "The intruder reads files as the owner. A new password would not stop them, because the session stays open."),
    "rogue_account": ("high", "An administrator account exists that nobody asked for.", "The intruder can come back at any time, even after every other password is changed."),
    "ransomware": ("critical", "Several documents were destroyed within seconds, and the account that did it is still signed in.", "{files} cannot be read any more. The approved copies are safe. Files this account could never open are untouched."),
    "data_theft": ("critical", "Confidential documents went to an address nobody approved.", "{size} MB left. Closing the account stops more, but what is already gone cannot be called back."),
    "web_skimmer": ("critical", "Every customer who pays now sends their card number to a stranger.", "The shop still works, so nobody would notice. Putting the approved page back ends it at once."),
}


def _assess(db: Session, incident: Incident, events: list[Event]) -> tuple[str, str, str]:
    assets = list(db.scalars(select(Asset).where(Asset.id.in_(incident.asset_ids))))
    critical = [a.name for a in assets if a.criticality in ("high", "critical")]
    kind = incident.incident_type
    if kind == "config_drift":
        fields = sorted({c["field"] for e in events for c in e.fields.get("changes", [])})
        weak = sorted(set(fields) & SECURITY_FIELDS)
        level = "high" if weak and critical else "medium"
        return (level, f"Security settings changed ({', '.join(weak) or 'none'}) on {', '.join(critical) or 'a lab asset'}.",
                f"The portal is running with {plural(len(fields), 'unapproved setting')}: {', '.join(fields)}.")
    if kind == "file_tamper":
        writes = [e for e in events if e.action == "write"]
        reads = sum(e.action == "read" and e.outcome == "success" for e in events)
        return ("high" if writes else "medium",
                "A protected document was altered." if writes else "A protected document was read without approval.",
                f"{plural(reads, 'read')} and {plural(len(writes), 'write')} on a protected document by an unapproved account.")
    if kind == "account_compromise":
        denied = sum(e.outcome == "denied" for e in events)
        return ("high", "A sign-in succeeded after repeated failures from an unrecognized device.",
                f"The account has live sessions; {plural(denied, 'request')} to restricted documents already denied.")
    if kind in STAKES:
        level, reason, impact = STAKES[kind]
        size = sum(int(e.fields.get("bytes", 0)) for e in events if e.event_type == "network") // 1_000_000
        files = len({e.fields.get("resource") for e in events if e.event_type == "integrity" and e.outcome == "mismatch"})
        return level, reason, impact.format(size=size, files=plural(files, "document"), prompts=sum(e.action == "mfa_prompt" and e.outcome == "denied" for e in events),
                                            tried=len({e.identity_id for e in events if e.outcome == "failure"}))
    return ("medium", "Untrusted text attempted to redirect the AI analyst. No permission depends on that text.",
            "None observed so far: the text can only matter if an agent is allowed to act on it.")


def _relationships(db: Session, incident: Incident, events: list[Event]) -> None:
    edges: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
    for e in events:
        asset = f"asset:{e.asset_id}"
        if e.fields.get("resource"):
            resource = f"resource:{e.fields['resource']}"
            edges[(asset, resource, "hosts", "derived")].append(e.id)
            if e.identity_id:
                verb = f"{e.action} ({e.outcome})" if e.event_type == "file_access" else "changed"
                edges[(f"identity:{e.identity_id}", resource, verb, "observed")].append(e.id)
            if e.fields.get("granted_to"):
                edges[(f"identity:{e.fields['granted_to']}", resource, "granted access", "observed")].append(e.id)
        elif e.identity_id:
            edges[(f"identity:{e.identity_id}", asset, f"{e.action} ({e.outcome})", "observed")].append(e.id)
    for asset_id in incident.asset_ids:
        ids = [e.id for e in events if e.asset_id == asset_id]
        edges[(f"incident:{incident.id}", f"asset:{asset_id}", "affects", "derived")] += ids
    for (source, target, relation, basis), ids in edges.items():
        stmt = insert(Relationship).values(
            workspace_id=incident.workspace_id, incident_id=incident.id, source_ref=source, target_ref=target,
            relation=relation[:40], basis=basis, evidence_ids=ids, at=utcnow())
        db.execute(stmt.on_conflict_do_update(
            constraint="relationship_unique", set_={"evidence_ids": stmt.excluded.evidence_ids}))
