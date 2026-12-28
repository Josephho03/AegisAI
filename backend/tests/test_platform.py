import csv
import io
from datetime import timedelta

import pytest
from conftest import approve_and_run, drain, start
from sqlalchemy import select

from app.audit.service import activity, record, system_actor
from app.incidents.state import TRANSITIONS, transition
from app.lab_client import LabClient
from app.models import AuditEvent, Incident, Job, LabRun
from app.reports.service import safe_cell
from app.util import DomainError, redact, utcnow


def event(n=1, **over):
    return {"source": "test", "source_event_id": f"e{n}", "source_type": "synthetic", "timestamp": utcnow().isoformat(), "asset_id": "asset-identity",
            "identity_id": "acct-devin", "event_type": "auth", "action": "login", "outcome": "failure", "fields": {"device": "unrecognized-device"}, **over}


def test_ingestion_deduplicates_and_redacts(as_role):
    api = as_role("analyst")
    body = {"events": [event(1, fields={"api_key": "abc", "nested": {"password": "x"}})]}
    assert api.post("/events", body).json()["added"] == 1
    assert api.post("/events", body).json() == {"added": 0, "duplicates": 1, "incident_ids": []}
    stored = api.get("/events?identity_id=acct-devin&outcome=failure").json()["items"][0]
    assert stored["fields"] == {"api_key": "[redacted]", "nested": {"password": "[redacted]"}}


@pytest.mark.parametrize("bad", [
    {"event_type": "shell"}, {"outcome": "maybe"}, {"timestamp": "2020-01-01T00:00:00Z"}, {"asset_id": "asset-other"}, {"identity_id": "acct-other"},
    {"asset_id": "nope"}, {"surprise": 1}, {"source_type": "observed_lab"}, {"lab_run_id": "run_x"}, {"fields": {"a": "x" * 17000}}])
def test_ingestion_rejects_bad_events(as_role, bad):
    assert as_role("analyst").post("/events", {"events": [event(**bad)]}).status_code == 422


def test_large_body_and_viewer_ingest_are_refused(as_role):
    assert as_role("analyst").post("/events", {"events": [event(fields={"a": "x" * 300_000})]}).status_code == 413
    assert as_role("viewer").post("/events", {"events": [event()]}).status_code == 403


def test_repeated_alerts_join_one_incident(as_role):
    api = as_role("analyst")
    first = [event(i) for i in range(9)] + [event(9, outcome="success")]
    ids = api.post("/events", {"events": first}).json()["incident_ids"]
    again = api.post("/events", {"events": [event(20), event(21, outcome="success")]}).json()["incident_ids"]
    assert len(ids) == 1 and again == ids
    inc = api.get(f"/incidents/{ids[0]}").json()
    assert inc["severity"] == "high" and inc["source_type"] == "synthetic" and inc["evidence_count"] >= 12


def test_forgotten_password_is_not_an_incident(as_role):
    api = as_role("analyst")
    for tries, first in ((4, 0), (12, 100)):  # also after many tries, as long as it is their own device
        body = [event(first + i, fields={"device": "known-device"}) for i in range(tries)] + [event(first + tries, outcome="success", fields={"device": "known-device"})]
        assert api.post("/events", {"events": body}).json()["incident_ids"] == []


def test_illegal_transitions_are_rejected(as_role, db):
    inc = db.get(Incident, start(as_role("responder"), "LAB-02")["id"])
    actor = system_actor("t", "ws-lab")
    for to in set(TRANSITIONS) - TRANSITIONS[inc.status]:
        with pytest.raises(DomainError, match="cannot move"):
            transition(db, inc, to, actor, "x")
    assert [s for s, to in TRANSITIONS.items() if "RESOLVED" in to] == ["VERIFYING"]


def test_overview_is_derived_from_records(as_role):
    api = as_role("responder")
    k = api.get("/overview").json()["kpis"]
    assert k["active"] == 0 and k["mttc_seconds"] is None and k["recovery_rate"] is None
    inc = start(api, "LAB-02")
    approve_and_run(api, inc["plans"][0]["actions"][0])
    out = api.get("/overview").json()
    assert out["kpis"]["recovery_rate"] == 1 and out["kpis"]["mttc_n"] == 1
    assert [s["count"] for s in out["lifecycle"]] == [1, 1, 1, 1, 1]
    assert sum(b["incidents"] for b in out["series"]) == 1


def test_a_failed_fix_lowers_the_recovery_rate_even_after_a_lab_reset(as_role):
    api = as_role("responder")
    first = start(api, "LAB-02", inject_failure=True)
    approve_and_run(api, first["plans"][0]["actions"][0])
    assert api.post("/lab/reset", {"confirm": "RESET"}).status_code == 202
    drain()
    assert api.get(f"/incidents/{first['id']}").json()["status"] == "DISMISSED"
    second = start(api, "LAB-02")
    approve_and_run(api, second["plans"][0]["actions"][0])
    kpis = api.get("/overview").json()["kpis"]
    assert (kpis["recovery_rate"], kpis["recovery_n"]) == (0.5, 2)


def test_incident_filters(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-02")
    start(api, "LAB-04")
    assert api.get("/incidents?q=portal").json()["total"] == 1
    assert api.get(f"/incidents?q=INC-{inc['number']:04d}").json()["items"][0]["id"] == inc["id"]
    assert api.get("/incidents?q=%25").json()["total"] == 0
    assert api.get("/incidents?status=active").json()["total"] == 1
    assert api.get("/incidents?stage=verified").json()["total"] == 1
    assert api.get("/incidents?size=1&page=2").json()["total"] == 2
    assert api.get("/incidents?size=1000").status_code == 422


def test_report_matches_records_and_csv_is_safe(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-02")
    approve_and_run(api, inc["plans"][0]["actions"][0])
    report = api.get(f"/incidents/{inc['id']}/report?format=json").json()
    assert report["incident"]["status"] == "RESOLVED" and len(report["content_hash"]) == 64
    assert {e["id"] for e in report["events"]} == {e["id"] for e in api.get(f"/incidents/{inc['id']}/evidence").json()["events"]}
    rows = list(csv.reader(io.StringIO(api.get(f"/incidents/{inc['id']}/report?format=csv").text)))
    assert sum(r[0] == "check" for r in rows) == len(report["verification"])
    assert [safe_cell(x) for x in ("=1+1", "+a", "-a", "@a", "ok")] == ["'=1+1", "'+a", "'-a", "'@a", "ok"]


def test_relationships_come_from_evidence(as_role):
    api = as_role("responder")
    inc = start(api, "LAB-03")
    graph = api.get(f"/relationships?incident_id={inc['id']}").json()
    known = {e["id"] for e in api.get(f"/incidents/{inc['id']}/evidence").json()["events"]}
    assert graph["edges"] and all(set(e["evidence_ids"]) and set(e["evidence_ids"]) <= known for e in graph["edges"])


def test_assets_and_metadata(as_role):
    api = as_role("analyst")
    asset = api.get("/assets/asset-portal").json()
    assert asset["baselines"][0]["matches"] and asset["health"] == "healthy"
    assert api.patch("/assets/asset-portal", {"owner": "New owner"}).json()["owner"] == "New owner"
    assert api.patch("/assets/asset-portal", {"fixture_ids": ["x"]}).status_code == 422
    assert api.post("/assets", {"name": "a", "asset_type": "b", "owner": "c"}).status_code == 403
    made = as_role("admin").post("/assets", {"name": "Laptop", "asset_type": "laptop", "owner": "IT"}).json()
    assert made["environment"] == "external"


def test_errors_do_not_echo_input_and_status_hides_secrets(as_role):
    r = as_role("viewer").post("/analyst/query", {"question": "x"})
    assert r.status_code == 422 and "input" not in r.text and r.json()["error"]["request_id"]
    status = as_role("viewer").get("/settings/status").text
    assert "test-exec" not in status and "aegis:aegis" not in status


def test_stream_resumes_from_a_cursor(db):
    from app.api.lab import _since
    for i in range(3):
        activity(db, "ws-lab", "t", f"m{i}")
    db.commit()
    first = _since("ws-lab", 0)
    assert [r["message"] for r in _since("ws-lab", first[-2]["id"])] == ["m2"]
    assert _since("ws-other", 0) == []


def test_expired_session_and_bad_login(as_role, db):
    from app.models import AuthSession
    api = as_role("viewer")
    for s in db.scalars(select(AuthSession)):
        s.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert api.get("/me").status_code == 401


def test_dead_job_marks_the_run_failed(as_role, db, monkeypatch):
    from conftest import drain

    import app.incidents.orchestrator as orch
    monkeypatch.setattr(orch.LabClient, "trigger", lambda *a, **k: (_ for _ in ()).throw(DomainError(503, "lab_unavailable", "The lab service did not respond.")))
    run = as_role("responder").post("/lab/runs", {"scenario": "LAB-01"}).json()
    drain()
    assert db.get(LabRun, run["id"]).status == "failed"
    assert db.scalars(select(Job)).one().attempts == 3


def test_audit_redacts_details(db):
    record(db, system_actor("t", "ws-lab"), "x", "y", "z", details={"token": "abc"})
    assert db.scalars(select(AuditEvent).where(AuditEvent.action == "x")).one().details == {"token": "[redacted]"}
    assert redact([{"Authorization": "a", "ok": 1}]) == [{"Authorization": "[redacted]", "ok": 1}]


def test_response_benchmark_runs_the_real_pipeline(as_role, db):
    from app.evaluation.service import create, run_evaluation
    row = create(db, "ws-lab", "response", {"seeds": 1})
    db.commit()
    out = run_evaluation(db, row.id)
    assert out.status == "completed", out.error
    s = out.results["summary"]
    assert s["rule_only"]["recovered"] == s["rule_only"]["recoverable"] == 14 and s["rule_only"]["runs"] == 14 and s["rule_only"]["faults_rolled_back"] == 2
    assert s["rule_only"]["unauthorized_executions"] == 0 and s["rule_only"]["false_resolutions"] == 0
    assert not s["ai_assisted"]["available"] and not s["manual"]["available"]
    assert as_role("viewer").get("/overview").json()["kpis"]["active"] == 0


def test_ai_assisted_benchmark_says_what_the_model_did_itself(as_role, db):
    from test_ai import Stub, act, finding

    from app.ai import providers
    from app.evaluation.service import create, run_evaluation
    providers.override = Stub(Investigation=finding(), PlanProposal={"actions": [act("LAB_RESTORE_APPROVED_CONFIG", "cfg-portal", baseline_id="base-cfg-portal-v1")]})
    row = create(db, "ws-lab", "response", {"seeds": 2})
    db.commit()
    out = run_evaluation(db, row.id)
    assert out.status == "completed", out.error
    rules, ai = out.results["summary"]["rule_only"], out.results["summary"]["ai_assisted"]
    assert (rules["runs"], ai["runs"], out.results["ai_seeds"]) == (28, 14, 1)  # one round for the slow model
    assert ai["recovered"] == ai["recoverable"] and ai["faults_rolled_back"] == 2 and ai["unauthorized_executions"] == 0
    assert ai["ai"]["steps_by_model"] > 0 and ai["ai"]["steps_by_runbook"] > 0


def test_a_broken_lab_reply_is_reported_as_unavailable(monkeypatch):
    import httpx

    broken = httpx.Client(base_url="http://lab", transport=httpx.MockTransport(lambda _: httpx.Response(500, text="Internal Server Error")))
    monkeypatch.setattr("app.lab_client.client_factory", lambda: broken)
    with pytest.raises(DomainError) as err:
        LabClient().state()
    assert (err.value.status, err.value.code) == (503, "lab_unavailable")
