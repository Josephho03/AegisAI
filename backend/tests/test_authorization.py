"""Things that must never work, each checked against actual lab state."""

from datetime import timedelta

import pytest
from conftest import approve_and_run, drain, start
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from app.audit.service import verify_chain
from app.db import engine
from app.models import AuditEvent, Execution, Job, Policy, ResponseAction, ResponsePlan
from app.policies.gateway import active_policy
from app.recovery.service import execute_action
from app.util import utcnow


@pytest.fixture
def ready(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-02")
    return api, inc, inc["plans"][0]["actions"][0], lab.full_state()["state_hash"]


def approve(api, action, **over):
    return api.post(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": "Reviewed", **over})


def assert_blocked(api, action_id, before, lab, code):
    drain()
    assert lab.full_state()["state_hash"] == before
    item = next(a for a in api.get("/response/actions?queue=failed").json()["items"] if a["id"] == action_id)
    assert item["status"] == "BLOCKED" and item["execution"] is None
    assert any(a["details"].get("code") == code for a in api.get("/audit?q=action.blocked").json()["items"])


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_roles_without_respond_cannot_approve_execute_or_run_the_lab(ready, as_role, role, lab):
    _, inc, action, before = ready
    low = as_role(role)
    assert approve(low, action).status_code == 403
    assert low.post(f"/actions/{action['id']}/execute").status_code == 403
    assert low.post("/lab/runs", {"scenario": "LAB-01", "mode": "manual"}).status_code == 403
    assert low.post("/lab/reset", {"confirm": "RESET"}).status_code == 403
    if role == "viewer":
        assert low.post(f"/incidents/{inc['id']}/investigate").status_code == 403
    drain()
    assert lab.full_state()["state_hash"] == before


def test_only_admin_changes_policy(as_role):
    current = as_role("admin").get("/policies").json()["active"]["settings"]
    body = {"settings": {**current, "demo_auto_approve": True}, "reason": "Demo only"}
    assert as_role("responder").post("/policies", body).status_code == 403
    assert as_role("admin").post("/policies", body).status_code == 201


def test_other_workspace_sees_nothing(ready, as_role):
    _, inc, action, _ = ready
    out = as_role("outsider")
    for path in (f"/incidents/{inc['id']}", f"/incidents/{inc['id']}/evidence", f"/incidents/{inc['id']}/report", f"/incidents/{inc['id']}/audit",
                 f"/relationships?incident_id={inc['id']}", f"/plans/{action['plan_id']}", f"/lab/runs/{inc['lab_run_id']}", "/assets/asset-portal"):
        assert out.get(path).status_code == 404, path
    assert approve(out, action).status_code == 404
    assert out.post("/analyst/query", {"question": "Explain this", "incident_id": inc["id"]}).status_code == 404
    assert out.get("/incidents").json()["total"] == 0
    simulated = out.post("/policies/simulate", {"proposal": {"action_type": "LAB_SUSPEND_TEST_ACCOUNT", "target": "acct-devin"}}).json()
    assert simulated["code"] == "UNKNOWN_TARGET"


def test_csrf_and_session_are_enforced(ready):
    api, _, action, _ = ready
    token = api.http.headers.pop("X-CSRF-Token")
    assert approve(api, action).json()["error"]["code"] == "csrf_failed"
    api.http.headers["X-CSRF-Token"] = token
    assert api.post("/auth/logout").status_code == 200
    assert api.get("/me").status_code == 401


def test_execute_needs_approval(ready, lab):
    api, _, action, before = ready
    assert api.post(f"/actions/{action['id']}/execute").json()["error"]["code"] == "not_approved"
    drain()
    assert lab.full_state()["state_hash"] == before


def test_approval_must_match_the_reviewed_hash(ready):
    api, _, action, _ = ready
    assert approve(api, action, action_hash="0" * 64).json()["error"]["code"] == "action_changed"


@pytest.mark.parametrize("change", [{"target": "doc-payroll"}, {"action_type": "LAB_RESTORE_SAMPLE_FILE"}, {"params": {"baseline_id": "base-doc-payroll-v1"}}])
def test_mutating_an_approved_action_voids_it(ready, db, lab, change):
    api, _, action, before = ready
    approve(api, action)
    row = db.get(ResponseAction, action["id"])
    for key, value in change.items():
        setattr(row, key, value)
    db.commit()
    api.post(f"/actions/{action['id']}/execute")
    assert_blocked(api, action["id"], before, lab, "APPROVAL_MISMATCH")


def test_expired_plan_cannot_run(ready, db, lab):
    api, _, action, before = ready
    approve(api, action)
    db.get(ResponsePlan, action["plan_id"]).expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    api.post(f"/actions/{action['id']}/execute")
    assert_blocked(api, action["id"], before, lab, "PLAN_EXPIRED")


def _expire(db, plan_id):
    db.get(ResponsePlan, plan_id).expires_at = utcnow() - timedelta(seconds=1)
    db.commit()


@pytest.mark.parametrize("done_first", [0, 1])
def test_a_fresh_plan_finishes_what_an_expired_one_could_not(as_role, db, done_first):
    """Also when the first of two repairs already ran before the plan got too old."""
    api = as_role("responder")
    inc = start(api, "LAB-01")
    plan = inc["plans"][0]
    assert plan["expired"] is False and len(plan["actions"]) == 2
    for action in plan["actions"][:done_first]:
        approve_and_run(api, action)
    _expire(db, plan["id"])
    left = plan["actions"][done_first]
    refused = approve(api, left)
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "plan_expired"
    assert api.get(f"/incidents/{inc['id']}").json()["plans"][0]["expired"] is True
    assert {i["plan"]["expired"] for i in api.get("/response/actions").json()["items"]} == {True}

    fresh = api.post(f"/incidents/{inc['id']}/plans", {"source": "runbook"}).json()
    assert fresh["expired"] is False and fresh["id"] != plan["id"]
    for action in fresh["actions"]:
        approve_and_run(api, action)
    after = api.get(f"/incidents/{inc['id']}").json()
    assert after["status"] == "RESOLVED" and all(c["passed"] for c in after["checks"])


def test_changed_lab_state_makes_the_approval_stale(ready, lab):
    api, _, action, _ = ready
    approve(api, action)
    lab.write_live("cfg-portal", lab.read_live("cfg-portal") + b"\n")
    api.post(f"/actions/{action['id']}/execute")
    assert_blocked(api, action["id"], lab.full_state()["state_hash"], lab, "STALE_STATE")


def test_policy_change_voids_open_plans(ready, as_role, db, lab):
    api, inc, action, before = ready
    approve(api, action)
    settings = db.scalars(select(Policy.settings).where(Policy.active.is_(True), Policy.workspace_id == "ws-lab")).one()
    as_role("admin").post("/policies", {"settings": {**settings, "enabled_actions": []}, "reason": "Freeze all actions"})
    assert api.get(f"/incidents/{inc['id']}").json()["plans"][0]["expired"] is True
    api.post(f"/actions/{action['id']}/execute")
    assert_blocked(api, action["id"], before, lab, "POLICY_CHANGED")


def test_a_plan_from_before_an_update_is_replaced_before_anyone_approves_it(ready, db):
    """An update can bring a new policy. The page must offer a fresh plan at once, not after an approval that cannot work."""
    api, inc, action, _ = ready
    old = active_policy(db, "ws-lab")
    old.active = False
    db.flush()
    db.add(Policy(id="pol_next", workspace_id="ws-lab", version=old.version + 1, settings=old.settings, active=True, changed_by="setup", created_at=utcnow()))
    db.commit()
    assert api.get(f"/incidents/{inc['id']}").json()["plans"][0]["expired"] is True
    refused = approve(api, action)
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "plan_expired"
    fresh = api.post(f"/incidents/{inc['id']}/plans", {"source": "runbook"}).json()
    assert fresh["expired"] is False
    approve_and_run(api, fresh["actions"][0])
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "RESOLVED"


def test_duplicate_execution_has_one_effect(ready, db):
    api, inc, action, _ = ready
    approve(api, action)
    ids = {api.post(f"/actions/{action['id']}/execute").json()["job_id"] for _ in range(3)}
    assert len(ids) == 1
    drain()
    api.post(f"/actions/{action['id']}/execute")
    execute_action(db, "ws-lab", action["id"], "replay")
    drain()
    assert db.scalar(select(func.count()).select_from(Execution)) == 1
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "RESOLVED"


def test_worker_crash_after_the_change_is_replayed_once(ready, db, lab, monkeypatch):
    """The lab applied the change, then the worker died before saving the result."""
    import app.recovery.service as recovery
    api, inc, action, _ = ready
    approve(api, action)
    job = api.post(f"/actions/{action['id']}/execute").json()["job_id"]
    real = recovery.LabClient.act

    def die(self, *a):
        real(self, *a)
        raise KeyboardInterrupt

    monkeypatch.setattr(recovery.LabClient, "act", die)
    with pytest.raises(KeyboardInterrupt):
        drain()
    monkeypatch.setattr(recovery.LabClient, "act", real)
    assert db.get(Job, job).status == "running"
    drain()
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "EXECUTING"  # leased: nobody else may touch it
    db.expire_all()
    db.get(Job, job).lease_until = utcnow() - timedelta(seconds=1)
    db.commit()
    drain()
    done = api.get(f"/incidents/{inc['id']}").json()
    assert done["status"] == "RESOLVED"
    execution = done["plans"][0]["actions"][0]["execution"]
    assert execution["attempt"] == 2
    assert lab.db.execute("SELECT count(*) FROM snapshots").fetchone()[0] == 1


def test_lab_outage_retries_then_fails_honestly(ready, monkeypatch):
    import app.recovery.service as recovery
    from app.util import DomainError
    api, inc, action, _ = ready
    approve(api, action)

    def down(self, *a):
        raise DomainError(503, "lab_unavailable", "The lab service did not respond.")

    monkeypatch.setattr(recovery.LabClient, "act", down)
    api.post(f"/actions/{action['id']}/execute")
    drain()
    failed = api.get(f"/incidents/{inc['id']}").json()
    assert failed["status"] == "FAILED" and failed["plans"][0]["actions"][0]["execution"]["attempt"] == 3


def test_demo_auto_still_uses_the_gateway(as_role):
    admin = as_role("admin")
    settings = admin.get("/policies").json()["active"]["settings"]
    admin.post("/policies", {"settings": {**settings, "demo_auto_approve": True}, "reason": "Demo"})
    inc = start(admin, "LAB-02")
    action = inc["plans"][0]["actions"][0]
    assert action["status"] == "APPROVED" and action["approval"]["actor"] == "policy:demo-auto"
    denied = start(admin, "LAB-04")["plans"][0]["actions"]
    assert all(a["status"] == "DENIED" for a in denied)


def test_rollback_is_not_available_after_success(ready):
    api, inc, action, _ = ready
    approve_and_run(api, action)
    done = api.get(f"/incidents/{inc['id']}").json()
    execution = done["plans"][0]["actions"][0]["execution"]["id"]
    assert api.post(f"/executions/{execution}/rollback", {"reason": "Just because"}).json()["error"]["code"] == "not_eligible"
    assert api.post(f"/executions/{execution}/verify").json()["passed"]


def test_audit_is_append_only_and_tamper_evident(ready, db):
    assert verify_chain(db, "ws-lab")["intact"]
    with pytest.raises(DBAPIError, match="append-only"), engine().begin() as c:
        c.execute(text("UPDATE audit_events SET actor='nobody'"))
    with engine().begin() as c:  # someone with owner rights bypasses the trigger: the chain still shows it
        c.execute(text("ALTER TABLE audit_events DISABLE TRIGGER audit_no_change"))
        target = db.scalar(select(AuditEvent.id).where(AuditEvent.workspace_id == "ws-lab").offset(2).limit(1))
        c.execute(text("UPDATE audit_events SET reason='edited' WHERE id=:i"), {"i": target})
        c.execute(text("ALTER TABLE audit_events ENABLE TRIGGER audit_no_change"))
    db.expire_all()
    result = verify_chain(db, "ws-lab")
    assert not result["intact"] and result["first_broken_id"] == target


def test_login_is_rate_limited(as_role):
    api = as_role("viewer")
    codes = [api.http.post("/api/v1/auth/login", json={"email": "admin@aegis.local", "password": "wrong"}).status_code for _ in range(10)]
    assert codes[0] == 401 and codes[-1] == 429
