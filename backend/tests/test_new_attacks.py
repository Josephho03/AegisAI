"""LAB-06 to LAB-12 end to end, and the rules behind them on their own."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from conftest import approve_and_run, start
from sqlalchemy import select

import app.seed as seed_module
from app.detection import patterns
from app.incidents.scenarios import BY_ID
from app.lab_client import LabClient
from app.models import Asset, Baseline, Identity, Policy
from app.util import DomainError
from service import scenarios as lab_moves

SUSPEND, REVOKE, RESTORE = "LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS", "LAB_RESTORE_SAMPLE_FILE"
EXPECT = {
    "LAB-06": ("ransomware", "R-FILE-03", [SUSPEND, REVOKE] + [RESTORE] * 4, "acct-noor"),
    "LAB-07": ("password_spray", "R-AUTH-02", [SUSPEND, REVOKE], "acct-theo"),
    "LAB-08": ("mfa_fatigue", "R-AUTH-03", [SUSPEND, REVOKE], "acct-lena"),
    "LAB-09": ("session_theft", "R-SESS-01", [REVOKE], "acct-mara"),
    "LAB-10": ("data_theft", "R-EXFIL-01", [SUSPEND, REVOKE], "acct-priya"),
    "LAB-11": ("web_skimmer", "R-WEB-01", ["LAB_RESTORE_APPROVED_PAGE"], None),
    "LAB-12": ("rogue_account", "R-ACCT-01", [SUSPEND, REVOKE], "acct-support2"),
}


def test_the_app_describes_exactly_the_attacks_the_lab_can_stage():
    assert set(BY_ID) == set(lab_moves.SCENARIOS)


@pytest.mark.parametrize("seed", [1, 2, 7])
@pytest.mark.parametrize("scenario", EXPECT)
def test_each_new_attack_is_caught_repaired_and_proven(as_role, lab, scenario, seed):
    kind, detector, steps, account = EXPECT[scenario]
    api = as_role("responder")
    inc = start(api, scenario, seed=seed)
    run = api.get(f"/lab/runs/{inc['lab_run_id']}").json()
    assert [i["incident_type"] for i in run["incidents"]] == [kind]  # one story, one incident
    assert detector in {d["detector"] for d in run["detections"]}
    actions = inc["plans"][0]["actions"]
    assert [a["action_type"] for a in actions] == steps and all(a["status"] == "PROPOSED" for a in actions)
    assert {a["target"] for a in actions if a["action_type"] in (SUSPEND, REVOKE)} == ({account} if account else set())
    assert inc["finding"]["body"]["hypotheses"] and inc["finding"]["body"]["missing_evidence"] and inc["finding"]["grounding"]["unknown_citations"] == []
    for action in actions:
        approve_and_run(api, action)
    done = api.get(f"/incidents/{inc['id']}").json()
    assert done["status"] == "RESOLVED", [c for c in done["checks"] if not c["passed"]]
    assert all(f["matches_baseline"] for f in LabClient().state()["files"].values())
    out = {a["id"] for a in LabClient().state()["accounts"] if a["status"] != "active"}
    assert out == ({account} if SUSPEND in steps else set())


def test_ransomware_cannot_touch_what_the_account_never_had(as_role, lab):
    before = lab.read_live("doc-payroll")
    inc = start(as_role("responder"), "LAB-06")
    assert lab.read_live("doc-payroll") == before
    assert lab.read_live("doc-contracts") != lab.approved_bytes("doc-contracts")
    assert inc["severity"] == "critical" and "4 documents" in inc["impact"]


def test_a_stolen_session_dies_but_its_owner_keeps_the_account(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-09")
    approve_and_run(api, inc["plans"][0]["actions"][0])
    assert LabClient().resource("sessions:acct-mara")["state"]["active_sessions"] == []
    assert LabClient().login("acct-mara")


def test_an_account_nobody_approved_can_be_shut_out_and_leaves_with_a_reset(as_role, db):
    api = as_role("responder")
    inc = start(api, "LAB-12")
    assert db.get(Identity, "acct-support2").kind == "unapproved"
    for action in inc["plans"][0]["actions"]:
        approve_and_run(api, action)
    with pytest.raises(DomainError, match="suspended"):
        LabClient().login("acct-support2")
    again = {s["id"]: s["busy"] for s in api.get("/lab/scenarios").json()["items"]}
    assert "Support Two cannot sign in" in again["LAB-12"]


def test_a_failed_page_repair_is_caught(as_role, lab):
    api = as_role("responder")
    inc = start(api, "LAB-11", inject_failure=True)
    approve_and_run(api, inc["plans"][0]["actions"][0])
    failed = api.get(f"/incidents/{inc['id']}").json()
    assert failed["status"] == "ROLLBACK_PENDING" and failed["resolved_at"] is None


def test_an_older_setup_gets_the_new_people_files_and_repair(db):
    """What a person's existing installation looks like when this version starts for the first time."""
    old = db.scalars(select(Policy).where(Policy.workspace_id == "ws-lab")).one()
    old.settings = {**old.settings, "enabled_actions": [a for a in old.settings["enabled_actions"] if "PAGE" not in a and "REVOKE" not in a], "max_actions_per_plan": 4}
    db.delete(db.get(Baseline, "base-web-checkout-v1"))
    db.flush()
    db.delete(db.get(Asset, "asset-checkout"))
    db.commit()
    seed_module.seed(db)
    policies = list(db.scalars(select(Policy).where(Policy.workspace_id == "ws-lab").order_by(Policy.version)))
    assert [p.active for p in policies] == [False, True] and policies[1].settings["max_actions_per_plan"] == 8
    assert "LAB_RESTORE_APPROVED_PAGE" in policies[1].settings["enabled_actions"]
    assert db.get(Baseline, "base-web-checkout-v1").details["scripts"] == ["https://pay.northwind.invalid/checkout.js"]
    seed_module.seed(db)
    assert len(list(db.scalars(select(Policy).where(Policy.workspace_id == "ws-lab")))) == 2  # the update happens once


# ---- the rules on their own ----------------------------------------------------------------

T0 = datetime(2026, 5, 4, 9, 0, tzinfo=UTC)


def ev(minute, who, kind="auth", action="login", outcome="failure", **fields):
    return SimpleNamespace(id=f"{minute}-{who}-{outcome}", timestamp=T0 + timedelta(minutes=minute), identity_id=who, event_type=kind, action=action, outcome=outcome, fields=fields)


def spraying(pause):
    return [ev(i * pause, f"p{i}", source_ip="203.0.113.9") for i in range(6)] + [ev(6 * pause, "victim", outcome="success", source_ip="203.0.113.9")]


def test_spraying_is_found_by_address_and_slow_spraying_slips_past():
    assert [h.identity for h in patterns.spray(spraying(1))] == ["victim"]
    assert patterns.spray(spraying(5)) == []  # honest: the coverage page says so


def test_one_person_failing_often_is_not_spraying():
    assert patterns.spray([ev(i / 10, "p1", source_ip="203.0.113.9") for i in range(9)] + [ev(1, "p1", outcome="success", source_ip="203.0.113.9")]) == []


def test_a_few_refused_prompts_are_normal():
    def night(n):
        return [ev(i / 2, "p", action="mfa_prompt", outcome="denied") for i in range(n)] + [ev(4, "p", action="mfa_prompt", outcome="success")]
    assert patterns.pushes(night(4)) == [] and len(patterns.pushes(night(5))) == 1


def test_the_approved_backup_is_not_theft_however_large():
    def sent(place, size):
        return patterns.uploads([ev(1, "p", kind="network", action="upload", outcome="success", destination=place, bytes=size)])
    assert sent("backup.northwind.invalid", 900_000_000) == [] and sent("drop.paste-box.invalid", 49_000_000) == []
    assert len(sent("drop.paste-box.invalid", 51_000_000)) == 1


def test_rewriting_a_document_normally_is_not_ransomware():
    words = "Supplier contracts and their dates, written by a person in ordinary words.\n" * 4
    assert lab_moves.readable(words) and not lab_moves.readable("kJ8/sQpZx1vN0aLw+Yb7TgR3mHcE5dUoF9iX2KtVqWjB6yGzPnSrMlAhCeDf4IuO" * 3)
    files = [ev(i, "p", kind="integrity", action="check", outcome="mismatch", resource=f"doc-{i}", readable=i > 1) for i in range(4)]
    assert patterns.scrambled(files) == []
