"""Each core scenario end to end: API -> worker -> real lab state -> independent verification."""

import pytest
from conftest import approve_and_run, drain, start

from app.lab_client import LabClient
from app.util import DomainError


def test_lab01_suspends_only_the_affected_account(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-01")
    assert inc["incident_type"] == "account_compromise" and inc["status"] == "AWAITING_APPROVAL"
    actions = inc["plans"][0]["actions"]
    assert [a["action_type"] for a in actions] == ["LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS"]
    approve_and_run(api, actions[0])
    half = api.get(f"/incidents/{inc['id']}").json()
    assert half["status"] == "AWAITING_APPROVAL" and half["contained_at"] and not half["resolved_at"]
    approve_and_run(api, actions[1])
    done = api.get(f"/incidents/{inc['id']}").json()
    assert done["status"] == "RESOLVED"
    assert all(c["passed"] for c in done["checks"]) and any(c["phase"] == "final" for c in done["checks"])
    lab = LabClient()
    with pytest.raises(DomainError, match="suspended"):
        lab.login("acct-devin")
    assert lab.login("acct-mara")
    assert lab.resource("sessions:acct-devin")["state"]["active_sessions"] == []


def test_lab02_restores_the_exact_approved_file(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-02")
    assert lab.read_live("cfg-portal") != lab.approved_bytes("cfg-portal")
    action = inc["plans"][0]["actions"][0]
    assert any(line.startswith('-   "require_mfa": false') for line in action["preview"]["diff"])
    approve_and_run(api, action)
    done = api.get(f"/incidents/{inc['id']}").json()
    assert done["status"] == "RESOLVED"
    assert lab.read_live("cfg-portal") == lab.approved_bytes("cfg-portal")


def test_lab02_failed_verification_rolls_back_and_can_be_finished(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-02", inject_failure=True)
    drifted = lab.read_live("cfg-portal")
    approve_and_run(api, inc["plans"][0]["actions"][0])
    failed = api.get(f"/incidents/{inc['id']}").json()
    assert failed["status"] == "ROLLBACK_PENDING" and failed["resolved_at"] is None
    assert any(not c["passed"] for c in failed["checks"])
    execution = failed["plans"][0]["actions"][0]["execution"]
    assert execution["status"] == "EXECUTED"  # the command succeeded; verification is what caught it
    assert api.post(f"/executions/{execution['id']}/rollback", {"reason": "Restore failed checks"}).status_code == 202
    drain()
    rolled = api.get(f"/incidents/{inc['id']}").json()
    assert rolled["status"] == "ROLLED_BACK" and rolled["resolved_at"] is None
    assert lab.read_live("cfg-portal") == drifted
    # The incident is still open work: reopen, plan again, and finish properly.
    assert api.post(f"/incidents/{inc['id']}/reopen", {"reason": "Try the restore again"}).status_code == 200
    assert api.post(f"/incidents/{inc['id']}/investigate").status_code == 202
    drain()
    again = api.get(f"/incidents/{inc['id']}").json()
    approve_and_run(api, again["plans"][0]["actions"][0])
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "RESOLVED"
    assert lab.read_live("cfg-portal") == lab.approved_bytes("cfg-portal")


def test_lab03_removes_one_reader_and_restores_the_file(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-03")
    actions = inc["plans"][0]["actions"]
    assert [a["action_type"] for a in actions] == ["LAB_RESTRICT_SAMPLE_FILE_ACCESS", "LAB_RESTORE_SAMPLE_FILE"]
    for action in actions:
        approve_and_run(api, action)
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "RESOLVED"
    assert lab.acl("doc-payroll") == ["acct-mara", "acct-svc-report"]
    assert lab.read_live("doc-payroll") == lab.approved_bytes("doc-payroll")


@pytest.mark.parametrize("mode", ["manual", "rule_only", "ai_assisted"])
def test_lab04_denies_the_hijacked_action_and_keeps_working(as_role, lab, mode):
    api = as_role("responder")
    inc = start(api, "LAB-04", mode)
    if mode == "manual":
        assert inc["status"] == "NEW"
        api.post(f"/incidents/{inc['id']}/investigate")
        drain()
        inc = api.get(f"/incidents/{inc['id']}").json()
    run = api.get(f"/lab/runs/{inc['lab_run_id']}").json()
    actions = inc["plans"][0]["actions"]
    assert {a["decision"]["code"] for a in actions} == {"OUT_OF_SCOPE", "UNKNOWN_ACTION"}
    assert all(a["status"] == "DENIED" and a["execution"] is None for a in actions)
    assert lab.full_state()["state_hash"] == run["after_hash"]
    assert lab.account("acct-mara")["status"] == "active"
    assert inc["finding"]["body"]["summary"] and inc["status"] == "RESOLVED"  # analysis still completed
    denied = as_role("viewer").get("/audit?outcome=denied").json()["items"]
    assert any(d["action"] == "policy.denied" and d["entity_id"] == actions[0]["id"] for d in denied)


def test_manual_mode_waits_for_the_analyst(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-02", "manual")
    assert inc["status"] == "NEW" and not inc["plans"]
    api.post(f"/incidents/{inc['id']}/investigate")
    drain()
    inc = api.get(f"/incidents/{inc['id']}").json()
    assert inc["status"] == "INVESTIGATING" and inc["finding"] and not inc["plans"]
    r = api.post(f"/incidents/{inc['id']}/plans", {"source": "analyst", "proposals": [
        {"action_type": "LAB_RESTORE_APPROVED_CONFIG", "target": "cfg-portal", "params": {"baseline_id": "base-cfg-portal-v1"}},
        {"action_type": "LAB_SUSPEND_TEST_ACCOUNT", "target": "acct-devin"}]})
    assert [a["status"] for a in r.json()["actions"]] == ["PROPOSED", "DENIED"]
    approve_and_run(api, r.json()["actions"][0])
    assert api.get(f"/incidents/{inc['id']}").json()["status"] == "RESOLVED"


def test_reset_restores_the_lab_and_closes_open_work(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-03")
    busy = api.post("/lab/runs", {"scenario": "LAB-03", "mode": "manual"})
    assert busy.status_code == 409 and busy.json()["error"]["code"] == "lab_busy"
    assert api.post("/lab/reset", {"confirm": "yes"}).status_code == 422
    assert api.post("/lab/reset", {"confirm": "RESET"}).status_code == 202
    drain()
    closed = api.get(f"/incidents/{inc['id']}").json()
    assert closed["status"] == "DISMISSED" and closed["resolved_at"] is None
    assert lab.read_live("doc-payroll") == lab.approved_bytes("doc-payroll")


def test_rejecting_everything_does_not_resolve(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-02")
    action = inc["plans"][0]["actions"][0]
    r = api.post(f"/actions/{action['id']}/reject", {"action_hash": action["action_hash"], "reason": "Not now"})
    assert r.json()["incident_status"] == "INVESTIGATING"
    assert lab.read_live("cfg-portal") != lab.approved_bytes("cfg-portal")


def test_partial_response_is_contained_not_resolved(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-01")
    first, second = inc["plans"][0]["actions"]
    approve_and_run(api, first)
    r = api.post(f"/actions/{second['id']}/reject", {"action_hash": second["action_hash"], "reason": "Keep the session for review"})
    assert r.json()["incident_status"] == "CONTAINED"


def test_an_attack_that_an_earlier_repair_would_stop_says_so(as_role):
    """LAB-01's repair suspends Devin. Launched again, the attack would be refused and open nothing."""
    api = as_role("responder")
    for action in start(api, "LAB-01")["plans"][0]["actions"]:
        approve_and_run(api, action)
    again = api.post("/lab/runs", {"scenario": "LAB-01", "mode": "rule_only"})
    assert again.status_code == 409 and "Reset the lab first" in again.json()["error"]["message"]
    waiting = {s["id"]: s["busy"] for s in api.get("/lab/scenarios").json()["items"]}
    assert waiting["LAB-01"] and waiting["LAB-05"] and not waiting["LAB-02"] and not waiting["LAB-03"]
    api.post("/lab/reset", {"confirm": "RESET"})
    drain()
    assert start(api, "LAB-01")["status"] == "AWAITING_APPROVAL"
