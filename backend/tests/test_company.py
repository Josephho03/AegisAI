"""Team accounts, two-step sign-in, sessions, the two-person rule, ownership and alerts."""

from __future__ import annotations

import base64
import time

import httpx
import pytest
from conftest import Api, drain, start
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.alerts import service as alerts
from app.auth import totp
from app.auth.service import limiter
from app.config import get_settings
from app.main import app
from app.models import AuditEvent, Execution, Job, User

PASSWORD = "test-password-1"


def sign_in(email, password=PASSWORD, code=""):
    return TestClient(app).post("/api/v1/auth/login", json={"email": email, "password": password, "code": code})


# ---- two-step sign-in ---------------------------------------------------------------------------

def test_codes_match_the_published_standard():
    # RFC 6238, appendix B, SHA-1: the last six digits of the listed eight-digit codes.
    secret = base64.b32encode(b"12345678901234567890").decode()  # the example key printed in the standard
    for at, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert totp.code_at(secret, at // 30) == want


def enable(api):
    key = api.post("/me/second-factor").json()["key"]
    codes = api.post("/me/second-factor/confirm", {"code": totp.code_at(key, int(time.time() // 30))}).json()["recovery_codes"]
    return key, codes


def test_second_factor_is_required_once_it_is_on_and_a_code_works_only_once():
    api = Api("analyst")
    key, codes = enable(api)
    assert sign_in("analyst@aegis.local").json()["error"]["code"] == "second_factor_required"
    assert sign_in("analyst@aegis.local", "wrong-password").json()["error"]["code"] == "invalid_login"  # says nothing about the second step
    used = totp.code_at(key, int(time.time() // 30))
    assert sign_in("analyst@aegis.local", code=used).json()["error"]["code"] == "second_factor_wrong"  # spent when it was set up
    fresh = totp.code_at(key, int(time.time() // 30) + 1)
    assert sign_in("analyst@aegis.local", code=fresh).status_code == 200
    assert sign_in("analyst@aegis.local", code=fresh).status_code == 401
    assert sign_in("analyst@aegis.local", code=codes[0].upper()).status_code == 200
    assert sign_in("analyst@aegis.local", code=codes[0]).status_code == 401


def test_second_factor_stays_off_until_a_code_is_confirmed_and_secrets_are_not_shown(db):
    api = Api("analyst")
    key = api.post("/me/second-factor").json()["key"]
    assert sign_in("analyst@aegis.local").status_code == 200
    assert api.post("/me/second-factor/confirm", {"code": "000000"}).status_code == 422
    assert key not in Api("admin").get("/team").text + api.get("/me").text
    assert key not in str([a.details for a in db.scalars(select(AuditEvent))])


def test_guessing_codes_is_slowed_down():
    api = Api("analyst")
    enable(api)
    limiter.clear()
    answers = [sign_in("analyst@aegis.local", code=f"{n:06d}").status_code for n in range(8)]
    assert answers[:6] == [401] * 6 and answers[6:] == [429] * 2


def test_turning_it_off_needs_the_password():
    api = Api("analyst")
    enable(api)
    assert api.post("/me/second-factor/off", {"password": "nope"}).status_code == 403
    assert api.post("/me/second-factor/off", {"password": PASSWORD}).status_code == 200
    assert sign_in("analyst@aegis.local").status_code == 200


# ---- people -----------------------------------------------------------------------------------------

def test_a_new_person_must_choose_a_password_before_anything_else():
    made = Api("admin").post("/team", {"email": "New.Person@example.org", "name": "New Person", "role": "analyst"}).json()
    first = made["temporary_password"]
    client = TestClient(app)
    assert client.post("/api/v1/auth/login", json={"email": "new.person@example.org", "password": first}).status_code == 200
    me = client.get("/api/v1/me").json()
    client.headers["X-CSRF-Token"] = me["csrf_token"]
    assert me["must_change_password"] and client.get("/api/v1/incidents").json()["error"]["code"] == "password_change_required"
    assert client.post("/api/v1/me/password", json={"current": first, "new": first}).json()["error"]["code"] == "same_password"
    assert client.post("/api/v1/me/password", json={"current": first, "new": "a much better one"}).status_code == 200
    assert client.get("/api/v1/incidents").status_code == 200
    assert client.get("/api/v1/me").json()["role"] == "analyst"


@pytest.mark.parametrize("role", ["viewer", "analyst", "responder"])
def test_only_admins_manage_people(role):
    api = Api(role)
    target = Api("admin").get("/team").json()["items"][0]["id"]
    assert api.get("/team").status_code == 403
    assert api.post("/team", {"email": "x@example.org", "name": "X", "role": "admin"}).status_code == 403
    assert api.patch(f"/team/{target}", {"role": "admin"}).status_code == 403
    assert api.post(f"/team/{target}/reset").status_code == 403


def test_a_role_change_ends_the_persons_sessions_and_an_admin_cannot_change_themself(db):
    admin, other = Api("admin"), Api("responder")
    ids = {u.email: u.id for u in db.scalars(select(User))}
    assert admin.patch(f"/team/{ids['responder@aegis.local']}", {"role": "viewer"}).json()["role"] == "viewer"
    assert other.get("/me").status_code == 401
    assert "respond" not in Api("responder").get("/me").json()["permissions"]
    assert admin.patch(f"/team/{ids['responder@aegis.local']}", {"enabled": False}).status_code == 200
    assert sign_in("responder@aegis.local").status_code == 401
    assert admin.patch(f"/team/{ids['admin@aegis.local']}", {"role": "viewer"}).json()["error"]["code"] == "yourself"
    assert admin.patch(f"/team/{ids['outsider@aegis.local']}", {"role": "viewer"}).status_code == 404  # another company


def test_reset_gives_a_new_password_and_removes_the_lost_phone(db):
    api = Api("analyst")
    enable(api)
    uid = db.scalar(select(User.id).where(User.email == "analyst@aegis.local"))
    fresh = Api("admin").post(f"/team/{uid}/reset").json()["temporary_password"]
    assert api.get("/me").status_code == 401
    assert sign_in("analyst@aegis.local").status_code == 401 and sign_in("analyst@aegis.local", fresh).status_code == 200


def test_sessions_can_be_listed_and_ended():
    here, there = Api("analyst"), Api("analyst")
    listed = here.get("/me/sessions").json()["items"]
    assert len(listed) == 2 and sum(s["current"] for s in listed) == 1
    assert here.post("/me/sessions/end-others").json()["ended"] == 1
    assert there.get("/me").status_code == 401 and here.get("/me").status_code == 200


def test_failed_sign_ins_are_recorded_without_the_typed_text(db):
    sign_in("nobody@example.org", "my-real-password")
    sign_in("analyst@aegis.local", "my-real-password")
    rows = [a for a in db.scalars(select(AuditEvent)) if a.action == "auth.login_failed"]
    assert [r.entity_id == "unknown" for r in rows] == [True, False]
    assert "my-real" not in str([(r.details, r.reason) for r in rows]) and "nobody" not in str([(r.details, r.reason, r.entity_id) for r in rows])


# ---- two-person rule ----------------------------------------------------------------------------------

def two_person(api):
    settings = api.get("/policies").json()["active"]["settings"]
    return api.post("/policies", {"settings": {**settings, "two_person_actions": ["LAB_RESTORE_APPROVED_CONFIG"]}, "reason": "Two people"})


def test_two_different_people_must_approve(db, lab):
    admin, responder = Api("admin"), Api("responder")
    assert two_person(admin).status_code == 201
    inc = start(responder, "LAB-02")
    action = inc["plans"][0]["actions"][0]
    assert action["approvals_needed"] == 2 and action["approved_by"] == []
    body = {"action_hash": action["action_hash"], "reason": "Looks right"}
    assert responder.post(f"/actions/{action['id']}/approve", body).json()["status"] == "PROPOSED"
    assert responder.post(f"/actions/{action['id']}/approve", body).json()["error"]["code"] == "second_person_needed"
    assert responder.post(f"/actions/{action['id']}/execute").status_code == 409
    drain()
    assert db.scalar(select(Execution.id)) is None and lab.read_live("cfg-portal") != lab.approved_bytes("cfg-portal")
    assert admin.post(f"/actions/{action['id']}/approve", body).json()["status"] == "APPROVED"
    assert admin.post(f"/actions/{action['id']}/execute").status_code == 202
    drain()
    done = responder.get(f"/incidents/{inc['id']}").json()
    assert done["status"] == "RESOLVED"
    assert done["plans"][0]["actions"][0]["approved_by"] == ["responder@aegis.local", "admin@aegis.local"]


def test_the_worker_checks_the_second_person_itself(db):
    """Even if a row were changed to APPROVED by mistake, the last gate counts the people again."""
    from app.models import ResponseAction
    from app.recovery.service import execute_action
    admin, responder = Api("admin"), Api("responder")
    two_person(admin)
    inc = start(responder, "LAB-02")
    action = inc["plans"][0]["actions"][0]
    responder.post(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": "Only me"})
    db.get(ResponseAction, action["id"]).status = "APPROVED"
    db.commit()
    assert execute_action(db, "ws-lab", action["id"], "responder@aegis.local") == "blocked: SECOND_PERSON_MISSING"


def test_the_rule_is_refused_when_only_one_person_could_approve(db):
    admin = Api("admin")
    uid = db.scalar(select(User.id).where(User.email == "responder@aegis.local"))
    admin.patch(f"/team/{uid}", {"role": "viewer"})
    assert two_person(admin).json()["error"]["code"] == "one_approver"


# ---- ownership --------------------------------------------------------------------------------------------

def test_an_incident_can_be_given_to_a_teammate_only():
    api = Api("responder")
    inc = start(api, "LAB-02")
    people = {p["email"]: p["id"] for p in api.get("/people").json()["items"]}
    assert "outsider@aegis.local" not in people
    assert api.post(f"/incidents/{inc['id']}/assign", {"user_id": people["analyst@aegis.local"]}).status_code == 200
    assert [i["id"] for i in Api("analyst").get("/incidents?owner=me").json()["items"]] == [inc["id"]]
    assert api.get("/incidents?owner=none").json()["total"] == 0
    assert api.post(f"/incidents/{inc['id']}/assign", {"user_id": "usr_nobody"}).status_code == 404
    assert Api("viewer").post(f"/incidents/{inc['id']}/assign", {"user_id": None}).status_code == 403


# ---- alerts --------------------------------------------------------------------------------------------------

@pytest.fixture
def webhook(monkeypatch):
    sent, answers = [], []
    monkeypatch.setattr(get_settings(), "alert_webhook_url", "https://hooks.slack.com/services/SECRET-PART")
    monkeypatch.setattr(get_settings(), "alert_lab", True)

    def reply(request):
        sent.append(request.read().decode())
        return httpx.Response(answers.pop(0) if answers else 200)
    monkeypatch.setattr(alerts, "client_factory", lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    return sent, answers


def test_a_serious_incident_is_sent_once(webhook, db):
    sent, _ = webhook
    api = Api("responder")
    inc = start(api, "LAB-02")
    assert len(sent) == 1 and inc["ref"] in sent[0] and "HIGH" in sent[0]
    assert "SECRET-PART" not in api.get("/settings/status").text and api.get("/settings/status").json()["alerts"]["detail"].endswith(" to hooks.slack.com.")
    assert "SECRET-PART" not in str([a.details for a in db.scalars(select(AuditEvent))])


def test_a_failed_alert_is_tried_again_and_recorded(webhook, db):
    sent, answers = webhook
    answers += [500]
    start(Api("responder"), "LAB-02")
    assert len(sent) == 2
    assert [a.outcome for a in db.scalars(select(AuditEvent).where(AuditEvent.action == "alert.sent").order_by(AuditEvent.id))] == ["failure", "success"]


def test_lab_incidents_and_unsafe_addresses_send_nothing(webhook, monkeypatch, db):
    sent, _ = webhook
    monkeypatch.setattr(get_settings(), "alert_lab", False)
    start(Api("responder"), "LAB-02")
    monkeypatch.setattr(get_settings(), "alert_webhook_url", "http://example.org/hook")
    assert not alerts.status()["on"] and Api("admin").post("/settings/alerts/test").status_code == 409
    assert sent == [] and db.scalar(select(Job.id).where(Job.kind == "alert")) is None
