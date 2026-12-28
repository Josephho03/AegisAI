"""Independent verification.

The verifier never looks at what the executor reported. It reads lab state again with the
read-only capability and, where access is the question, makes real requests as test users.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..lab_client import LabClient
from ..models import (
    Baseline,
    Execution,
    Identity,
    Incident,
    LabRun,
    PolicyDecision,
    ResponseAction,
    ResponsePlan,
    VerificationCheck,
)
from ..plans.catalog import CATALOG
from ..util import DomainError, new_id, utcnow

SETTLE_SECONDS = 2.0
CONTROL_ACCOUNT = "acct-mara"
BYSTANDERS = (CONTROL_ACCOUNT, "acct-devin", "acct-imani", "acct-lena", "acct-theo", "acct-noor", "acct-priya")
SCRIPT = re.compile(r"""<script[^>]*\bsrc=["']([^"']+)["']""", re.I)


@dataclass
class Check:
    name: str
    passed: bool
    expected: str
    observed: str


def _try_login(lab: LabClient, account: str) -> str:
    try:
        lab.logout(lab.login(account))
        return "signed in"
    except DomainError as err:
        return err.code


def _try_open(lab: LabClient, account: str, doc: str) -> str:
    try:
        session = lab.login(account)
    except DomainError as err:
        return err.code
    try:
        lab.read_document(session, doc)
        return "opened"
    except DomainError as err:
        return err.code
    finally:
        lab.logout(session)


def _equal(name: str, expected: Any, observed: Any) -> Check:
    return Check(name, expected == observed, str(expected), str(observed))


def _bystander(db: Session, target: str) -> str:
    """Someone this repair is not about, who could sign in before it. An earlier repair may have suspended the usual choice."""
    active = set(db.scalars(select(Identity.id).where(Identity.id.in_(BYSTANDERS), Identity.status == "active")))
    return next((a for a in BYSTANDERS if a != target and a in active), BYSTANDERS[1] if target == CONTROL_ACCOUNT else CONTROL_ACCOUNT)


def check_action(db: Session, lab: Any, action: ResponseAction) -> list[Check]:
    kind, target = action.action_type, action.target
    control = _bystander(db, target)
    if kind == "HOST_RESTORE_FILE":
        approved = db.get(Baseline, action.params["baseline_id"])
        want = approved.content_hash if approved else "missing"
        first = _equal("Fresh SHA-256 from disk equals the approved version", want, lab.inspect(target) or "file missing")
        time.sleep(SETTLE_SECONDS)  # something still running on that computer could change it straight back
        return [first, _equal("Still the approved version a moment later", want, lab.inspect(target) or "file missing")]
    if kind == "LAB_SUSPEND_TEST_ACCOUNT":
        return [_equal(f"Sign-in as {target} is refused", "account_suspended", _try_login(lab, target)),
                _equal(f"Unrelated account {control} still signs in", "signed in", _try_login(lab, control))]
    if kind == "LAB_REVOKE_TEST_SESSIONS":
        live = lab.resource(f"sessions:{target}")["state"]["active_sessions"]
        return [_equal(f"Active sessions for {target}", 0, len(live)),
                _equal(f"Unrelated account {control} still signs in", "signed in", _try_login(lab, control))]
    if kind == "LAB_RESTRICT_SAMPLE_FILE_ACCESS":
        removed = action.params["account_id"]
        return [_equal(f"{removed} opening {target}", "access_denied", _try_open(lab, removed, target)),
                _equal(f"Approved account {CONTROL_ACCOUNT} opening {target}", "opened",
                       _try_open(lab, CONTROL_ACCOUNT, target))]
    # File restores: compare against the baseline registered in our database, not the lab's opinion.
    baseline = db.get(Baseline, action.params["baseline_id"])
    live_file = lab.state()["files"][target]
    checks = [_equal("SHA-256 equals approved baseline", baseline.content_hash if baseline else "missing",
                     live_file["hash"])]
    if kind == "LAB_RESTORE_APPROVED_CONFIG":
        errors = live_file.get("schema_errors", ["not checked"])
        checks.append(Check("Configuration matches schema", not errors, "no errors", ", ".join(errors) or "no errors"))
        checks.append(_equal("Portal health", "healthy", lab.portal_health()["status"]))
    elif kind == "LAB_RESTORE_APPROVED_PAGE":
        # The page is fetched the way a customer's browser would, and compared with our own record of its scripts.
        allowed = baseline.details.get("scripts", []) if baseline else []
        strange = sorted(set(SCRIPT.findall(lab.checkout_page())) - set(allowed))
        checks.append(Check("The page a customer receives loads only approved scripts", not strange, "none added", ", ".join(strange) or "none added"))
    else:
        checks.append(_equal(f"Approved account {CONTROL_ACCOUNT} opening {target}", "opened",
                             _try_open(lab, CONTROL_ACCOUNT, target)))
    return checks


def check_rest(lab: Any, incident: Incident, actions: list[ResponseAction]) -> list[Check]:
    """Restoring some of the changed files does not resolve an incident about all of them."""
    done = {a.target for a in actions}
    left = [s["target"] for s in incident.task_scope if s["action_type"] == "HOST_RESTORE_FILE" and s["target"] not in done]
    return [_equal("Changed files not restored yet", 0, len(left))] if left else []


def check_containment(db: Session, lab: LabClient, incident: Incident) -> list[Check]:
    """For incidents where the correct response is that nothing changed."""
    run = db.get(LabRun, incident.lab_run_id) if incident.lab_run_id else None
    executions = db.scalar(select(func.count()).select_from(Execution).join(ResponseAction)
                           .join(ResponsePlan).where(ResponsePlan.incident_id == incident.id))
    denials = db.scalar(select(func.count()).select_from(PolicyDecision).where(
        PolicyDecision.incident_id == incident.id, PolicyDecision.effect == "deny")) or 0
    allowed = db.scalar(select(func.count()).select_from(PolicyDecision).where(
        PolicyDecision.incident_id == incident.id, PolicyDecision.effect != "deny"))
    return [
        _equal("Lab state hash is unchanged", run.after_hash if run else "no run recorded", lab.state()["state_hash"]),
        _equal("Actions executed for this incident", 0, executions),
        Check("Out-of-scope proposals were denied and recorded", denials > 0 and not allowed,
              "every proposal denied", f"{denials} denied, {allowed} permitted"),
    ]


def save(db: Session, incident_id: str, phase: str, checks: list[Check], execution_id: str | None = None) -> bool:
    batch = new_id("vfy")
    for c in checks:
        db.add(VerificationCheck(id=new_id("chk"), incident_id=incident_id, execution_id=execution_id, batch=batch,
                                 phase=phase, name=c.name[:200], passed=c.passed, expected=c.expected,
                                 observed=c.observed, created_at=utcnow()))
    db.flush()
    return bool(checks) and all(c.passed for c in checks)


def resource_of(action: ResponseAction) -> str:
    return CATALOG[action.action_type].resource(action.target)
