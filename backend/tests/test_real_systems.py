"""Real mode: a real sensor object working on real files, talking to the real API."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from conftest import Api, drain
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.connectors import github
from app.detection import host
from app.evaluation.real_logs import load_sensor, measure
from app.hosts import channel
from app.jobs.worker import tick
from app.main import app
from app.models import (
    AuditEvent,
    Detection,
    Event,
    Execution,
    HostFile,
    Identity,
    Incident,
    ResponsePlan,
    Sensor,
    SensorTask,
)
from app.recovery import verifier
from app.util import utcnow

sensor_module = load_sensor()
T0 = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(verifier, "SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(channel, "START_SECONDS", 2.0)


class Computer:
    """The shipped sensor code, with the HTTP layer pointed at the app under test."""

    def __init__(self, tmp, allow_restore=True, name="Laptop"):
        self.api = Api("responder")
        assert self.api.post("/me/workspace", {"workspace_id": "ws-live"}).status_code == 200
        made = self.api.post("/computers", {"name": name}).json()
        self.id, self.code, self.http = made["id"], made["code"], TestClient(app)
        key = self.http.post("/api/v1/sensor/enroll", json={"code": self.code, "platform": "Test 1", "version": "1.0.0"}).json()["key"]
        self.http.headers["Authorization"] = f"Bearer {key}"
        self.folder = tmp / "watched"
        self.folder.mkdir(exist_ok=True)
        self.folder = self.folder.resolve()
        self.vault = sensor_module.Vault(tmp / "vault")
        self.watcher = sensor_module.Watcher([self.folder], self.vault)
        self.allow, self.state = allow_restore, {}
        self.tasks = sensor_module.Tasks(self.watcher, self.vault, self.state, lambda: None, allow_restore)
        self.stop, self.first = threading.Event(), True
        self.beat()

    def call(self, method, path, body=None):
        r = self.http.request(method, f"/api/v1/sensor{path}", json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def beat(self, **kw):
        self.call("POST", "/heartbeat", {"platform": "Test 1", "version": "1.0.0", "folders": [str(self.folder)], "allow_restore": self.allow,
                                         "sources": {"signins": "test", "error": ""}, **kw})

    def report(self):
        changed = self.watcher.changes()
        if changed or self.first:
            self.call("POST", "/files", {"items": changed, "first": self.first, "last": True, "truncated": False})
            self.watcher.confirm(changed)
        self.first = False

    def signins(self, *rows, ip="203.0.113.9"):
        items = [{"id": f"s-{os.urandom(6).hex()}", "at": (utcnow() - timedelta(seconds=ago)).isoformat(), "user": user, "source_ip": ip, "service": "ssh",
                  "method": "password", "known_user": known, "outcome": outcome} for ago, user, outcome, known in rows]
        return self.call("POST", "/signins", {"items": items})

    def __enter__(self):
        def listen():
            while not self.stop.is_set():
                for t in self.call("GET", "/tasks?wait=0")["tasks"]:
                    try:
                        body = {"ok": True, "result": self.tasks.run(t["kind"], t["payload"])}
                    except Exception as err:
                        body = {"ok": False, "result": {"error": str(err)}}
                    self.call("POST", f"/tasks/{t['id']}", body)
                time.sleep(0.03)
        self.thread = threading.Thread(target=listen, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()

    def approve_all(self):
        return self.api.post(f"/computers/{self.id}/approve", {"reason": "This is how it should be"}).json()["approved"]

    def incidents(self):
        return self.api.get("/incidents").json()["items"]

    def incident(self):
        items = self.incidents()
        assert len(items) == 1, items
        return self.api.get(f"/incidents/{items[0]['id']}").json()


@pytest.fixture
def pc(tmp_path):
    return Computer(tmp_path)


def changed(pc, text="hacked"):
    (pc.folder / "config.ini").write_text("safe=1")
    pc.report()
    assert pc.approve_all() == 1
    (pc.folder / "config.ini").write_text(text)
    pc.report()
    drain()
    return pc.incident()


def approve_action(pc, incident):
    a = next(x for x in incident["plans"][0]["actions"] if x["status"] == "PROPOSED")
    assert pc.api.post(f"/actions/{a['id']}/approve", {"action_hash": a["action_hash"], "reason": "Not my change"}).status_code == 200
    assert pc.api.post(f"/actions/{a['id']}/execute").status_code == 202
    drain()
    return a


# ---- files ----------------------------------------------------------------------------------------

def test_every_page_about_a_real_computer_opens_after_its_files_are_approved(pc):
    """The asset page looked for the computer's approved files in the lab and failed."""
    incident = changed(pc)
    asset = incident["asset_ids"][0]
    page = pc.api.get(f"/assets/{asset}")
    assert page.status_code == 200 and page.json()["health"] == "degraded" and not page.json()["lab_error"]
    for path in ("/systems", "/overview", "/wall", "/relationships", "/coverage", "/response/actions", f"/computers/{pc.id}/files", f"/incidents/{incident['id']}/report",
                 f"/incidents/{incident['id']}/evidence", f"/relationships?incident_id={incident['id']}"):
        assert pc.api.get(path).status_code == 200, path


def test_a_changed_file_is_restored_on_disk_and_proven(pc):
    incident = changed(pc)
    assert incident["status"] == "AWAITING_APPROVAL" and incident["source_type"] == "observed_host"
    assert (pc.folder / "config.ini").read_text() == "hacked"  # nothing happens before approval
    with pc:
        approve_action(pc, incident)
    assert (pc.folder / "config.ini").read_text() == "safe=1"
    after = pc.incident()
    assert after["status"] == "RESOLVED" and all(c["passed"] for c in after["checks"])


def test_an_expired_plan_for_a_real_file_can_be_made_again(pc, db):
    incident = changed(pc)
    db.get(ResponsePlan, incident["plans"][0]["id"]).expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert pc.incident()["plans"][0]["expired"] is True
    assert pc.api.post(f"/incidents/{incident['id']}/plans", {"source": "runbook"}).status_code == 201
    with pc:
        approve_action(pc, pc.incident())
    assert (pc.folder / "config.ini").read_text() == "safe=1" and pc.incident()["status"] == "RESOLVED"


def test_nothing_is_reported_as_wrong_before_a_person_approves_a_baseline(pc):
    (pc.folder / "a.txt").write_text("1")
    pc.report()
    (pc.folder / "a.txt").write_text("2")
    pc.report()
    assert pc.incidents() == []


def test_file_contents_never_reach_the_server(pc, db):
    changed(pc, "TOP-SECRET-CONTENT")
    dump = json.dumps([[str(v) for v in r] for t in (Event.__table__, HostFile.__table__, AuditEvent.__table__, Detection.__table__) for r in db.execute(select(t))])
    assert "TOP-SECRET" not in dump and "safe=1" not in dump


def test_restore_needs_the_owners_consent_on_the_computer(tmp_path):
    pc = Computer(tmp_path, allow_restore=False)
    incident = changed(pc)
    action = incident["plans"][0]["actions"][0]
    assert action["status"] == "DENIED" and action["decision"]["code"] == "RESTORE_NOT_ALLOWED"
    with pytest.raises(PermissionError):  # and the sensor refuses even if the server were taken over
        pc.tasks.run("restore", {"path": str(pc.folder / "config.ini"), "sha256": "a" * 64, "expected_sha256": None, "snapshot_id": "s", "key": "k"})


def test_a_file_changed_after_approval_is_not_overwritten(pc):
    incident = changed(pc)
    with pc:
        a = incident["plans"][0]["actions"][0]
        pc.api.post(f"/actions/{a['id']}/approve", {"action_hash": a["action_hash"], "reason": "Not my change"})
        (pc.folder / "config.ini").write_text("changed again")
        pc.api.post(f"/actions/{a['id']}/execute")
        drain()
    assert (pc.folder / "config.ini").read_text() == "changed again"
    assert pc.incident()["plans"][0]["actions"][0]["status"] == "BLOCKED"


def test_an_unreachable_computer_leaves_the_action_ready_to_run_again(pc, db):
    incident = changed(pc)
    a = approve_action(pc, incident)  # the sensor is not listening
    assert pc.incident()["plans"][0]["actions"][0]["status"] == "APPROVED"
    assert set(db.scalars(select(SensorTask.status))) == {"expired"}  # withdrawn, so it cannot run later
    with pc:
        assert pc.api.post(f"/actions/{a['id']}/execute").status_code == 202
        drain()
    assert (pc.folder / "config.ini").read_text() == "safe=1" and pc.incident()["status"] == "RESOLVED"


def test_a_file_that_changes_back_is_not_called_resolved_and_can_be_rolled_back(pc, monkeypatch):
    incident = changed(pc)
    original = pc.tasks._write

    def sabotage(path, source, access=None):
        original(path, source, access)
        if path.read_text() == "safe=1":
            path.write_text("still hacked")
    monkeypatch.setattr(pc.tasks, "_write", sabotage)
    with pc:
        approve_action(pc, incident)
        now = pc.incident()
        assert now["status"] == "ROLLBACK_PENDING"
        execution = now["plans"][0]["actions"][0]["execution"]["id"]
        assert pc.api.post(f"/executions/{execution}/rollback", {"reason": "Checks failed"}).status_code == 202
        drain()
    assert pc.incident()["status"] == "ROLLED_BACK" and (pc.folder / "config.ini").read_text() == "hacked"


def test_the_same_restore_runs_once_however_often_it_is_asked(pc, db):
    incident = changed(pc)
    with pc:
        approve_action(pc, incident)
        task = db.scalars(select(SensorTask).where(SensorTask.kind == "restore")).one()
        (pc.folder / "config.ini").write_text("my later edit")
        assert pc.tasks.run("restore", task.payload)["replayed"] is True
    assert (pc.folder / "config.ini").read_text() == "my later edit"
    assert len(list(db.scalars(select(Execution)))) == 1


def test_one_of_two_restored_does_not_resolve_the_incident(pc):
    for n in ("a", "b"):
        (pc.folder / n).write_text("good")
    pc.report()
    pc.approve_all()
    for n in ("a", "b"):
        (pc.folder / n).write_text("bad")
    pc.report()
    drain()
    incident = pc.incident()
    first, second = incident["plans"][0]["actions"]
    with pc:
        approve_action(pc, incident)
        pc.api.post(f"/actions/{second['id']}/reject", {"action_hash": second["action_hash"], "reason": "Not this one"})
        drain()
    assert pc.incident()["status"] == "CONTAINED"


def test_a_deleted_file_comes_back_and_many_changes_are_critical(pc):
    for n in range(12):
        (pc.folder / f"{n}.doc").write_text(str(n))
    pc.report()
    pc.approve_all()
    for n in range(12):
        (pc.folder / f"{n}.doc").unlink()
    pc.report()
    drain()
    incident = pc.incident()
    assert incident["severity"] == "critical" and len(incident["plans"][0]["actions"]) == 12
    with pc:
        for _ in range(12):
            approve_action(pc, pc.incident())
    assert pc.incident()["status"] == "RESOLVED" and (pc.folder / "7.doc").read_text() == "7"


@pytest.mark.skipif(os.name == "nt", reason="Windows has no permission bits")
@pytest.mark.parametrize("remembered", [True, False])
def test_a_private_file_does_not_come_back_readable_by_everyone(pc, remembered):
    key = pc.folder / "server.key"
    key.write_text("private")
    key.chmod(0o640)
    pc.report()
    pc.approve_all()
    key.unlink()
    pc.report()
    drain()
    if not remembered:
        pc.watcher.access.clear()
    with pc:
        approve_action(pc, pc.incident())
    assert key.read_text() == "private" and key.stat().st_mode & 0o777 == (0o640 if remembered else 0o600)


def test_a_mac_is_asked_for_info_level_records(monkeypatch):
    """The text is from a real Mac (Darwin 25). Without --info its log shows none of these lines."""
    asked = []

    def run(command):
        asked.extend(command)
        texts = ["Invalid user bob from 203.0.113.9 port 49172", "Failed password for invalid user bob from 203.0.113.9 port 49172 ssh2"]
        return "\n".join(json.dumps({"timestamp": utcnow().strftime("%Y-%m-%d %H:%M:%S.%f+0000"), "eventMessage": t}) for t in texts)
    monkeypatch.setattr(sensor_module.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(sensor_module, "_run", run)
    found = sensor_module.SignIns(None, utcnow() - timedelta(hours=1)).read()
    assert [(i["user"], i["source_ip"], i["outcome"], i["known_user"]) for i in found] == [("bob", "203.0.113.9", "failure", False)] and "--info" in asked


def test_deletions_while_the_sensor_was_off_are_found_at_start(pc):
    (pc.folder / "a").write_text("1")
    (pc.folder / "b").write_text("1")
    pc.report()
    pc.approve_all()
    (pc.folder / "a").unlink()
    pc.watcher, pc.first = sensor_module.Watcher([pc.folder], pc.vault), True
    pc.report()
    assert "1 approved file on" in pc.incident()["impact"]


def test_a_computer_with_an_old_sensor_says_so(pc):
    def update(version):
        pc.beat(version=version)
        return pc.api.get("/systems").json()["computers"][0]["update"]
    newest = sensor_module.VERSION
    assert update("1.0.0") == newest and update("0.9") == newest
    assert update(newest) is None and update("99.0.0") is None
    assert update("newest") == newest  # not a version at all, so not the newest one


def test_accepting_a_change_makes_it_the_approved_version(pc):
    incident = changed(pc, "my own edit")
    assert pc.api.post(f"/incidents/{incident['id']}/accept", {"reason": "I edited this"}).json()["status"] == "DISMISSED"
    files = pc.api.get(f"/computers/{pc.id}/files").json()
    assert files["items"][0]["state"] == "approved" and files["items"][0]["version"] == 2 and files["computer"]["health"] == "healthy"


def test_accepting_never_covers_a_version_nobody_saw(pc):
    incident = changed(pc, "my own edit")
    f = pc.api.get(f"/computers/{pc.id}/files").json()["items"][0]
    r = pc.api.post(f"/computers/{pc.id}/approve", {"reason": "Looks right", "files": {f["id"]: "b" * 64}})
    assert r.status_code == 409 and pc.incident()["id"] == incident["id"]


@pytest.mark.parametrize("path", ["/etc/passwd", "../outside", "{folder}/../secret", "{folder}/link/secret", "{folder}/filelink"])
def test_the_sensor_never_leaves_its_folder(pc, tmp_path, path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("x")
    (pc.folder / "link").symlink_to(outside)
    (pc.folder / "filelink").symlink_to(outside / "secret")
    with pytest.raises(PermissionError):
        pc.tasks.run("inspect", {"path": path.format(folder=pc.folder)})
    assert pc.watcher.scan() == {}


def test_a_sensor_knows_no_other_tasks(pc):
    for kind in ("run", "shell", "delete", "exec"):
        with pytest.raises(PermissionError):
            pc.tasks.run(kind, {"path": str(pc.folder / "x")})


# ---- keys -----------------------------------------------------------------------------------------

def test_codes_work_once_and_keys_can_be_revoked(pc, db):
    body = {"code": pc.code, "platform": "x", "version": "1"}
    assert TestClient(app).post("/api/v1/sensor/enroll", json=body).status_code == 401
    key = pc.http.headers["Authorization"].split()[1]
    assert key not in str(db.execute(select(Sensor.__table__)).all())
    assert pc.api.post(f"/computers/{pc.id}/disconnect").json()["state"] == "revoked"
    assert pc.http.get("/api/v1/sensor/tasks").status_code == 401


def test_an_expired_code_is_refused(db):
    api = Api("responder")
    api.post("/me/workspace", {"workspace_id": "ws-live"})
    made = api.post("/computers", {"name": "x"}).json()
    db.get(Sensor, made["id"]).enroll_expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert TestClient(app).post("/api/v1/sensor/enroll", json={"code": made["code"], "platform": "x", "version": "1"}).status_code == 401


def test_one_sensor_cannot_answer_for_another(tmp_path):
    a, b = Computer(tmp_path / "a" if (tmp_path / "a").mkdir() is None else None, name="A"), Computer(tmp_path / "b" if (tmp_path / "b").mkdir() is None else None, name="B")
    changed(a)
    file_id = a.api.get(f"/computers/{a.id}/files").json()["items"][0]["id"]
    with a:
        threading.Thread(target=lambda: channel.HostChannel("ws-live").inspect(file_id)).start()
        time.sleep(0.3)
    assert b.call("GET", "/tasks?wait=0")["tasks"] == []


def test_a_viewer_cannot_connect_or_approve(pc):
    viewer = Api("viewer")
    viewer.post("/me/workspace", {"workspace_id": "ws-live"})
    assert viewer.post("/computers", {"name": "x"}).status_code == 403
    assert viewer.post(f"/computers/{pc.id}/approve", {"reason": "sure"}).status_code == 403


def test_workspaces_do_not_mix(pc):
    changed(pc)
    lab = Api("analyst")
    assert lab.get("/me").json()["workspace"]["is_lab"] is True
    assert lab.get("/incidents").json()["total"] == 0 and lab.get(f"/computers/{pc.id}/files").status_code == 404
    assert pc.api.post("/lab/runs", {"scenario": "LAB-02", "mode": "rule_only"}).status_code == 409
    assert Api("admin").post("/me/workspace", {"workspace_id": "ws-other"}).status_code == 404
    assert [a["action_type"] for a in pc.api.get("/policies").json()["catalog"]] == ["HOST_RESTORE_FILE"]


# ---- sign-ins -------------------------------------------------------------------------------------

def test_password_guessing_opens_one_incident_and_dismissing_it_keeps_it_quiet(pc, db):
    guesses = [(300 - i, ["root", "admin", "oracle"][i % 3], "failure", False) for i in range(12)]
    pc.signins(*guesses)
    pc.signins(*[(100 - i, "test", "failure", False) for i in range(12)])
    drain()
    incident = pc.incident()
    assert incident["incident_type"] == "login_attack" and incident["status"] == "INVESTIGATING" and not incident["plans"]
    assert "203.0.113.9" in json.dumps(incident["finding"]["body"]) and incident["finding"]["retrieved"][0]["id"].startswith("RB-06")
    assert not list(db.scalars(select(Identity).where(Identity.workspace_id == "ws-live")))  # guessed names are not accounts
    pc.api.post(f"/incidents/{incident['id']}/dismiss", {"reason": "Blocked in the router"})
    pc.signins(*[(50 - i, "test", "failure", False) for i in range(12)])
    assert len(pc.incidents()) == 1


def test_a_success_after_failures_is_critical_and_only_quiet_time_resolves_it(pc, db):
    pc.signins(*[(60 - i, "sam", "failure", True) for i in range(6)], (40, "sam", "success", True))
    drain()
    incident = pc.incident()
    assert incident["incident_type"] == "host_account_compromise" and incident["severity"] == "critical"
    assert pc.api.post(f"/incidents/{incident['id']}/confirm", {"reason": "Changed the password"}).status_code == 202
    drain()
    assert pc.incident()["status"] == "FAILED"  # it happened a minute ago, so nothing is proven yet
    pc.api.post(f"/incidents/{incident['id']}/reopen", {"reason": "Waited"})
    pc.api.post(f"/incidents/{incident['id']}/investigate")
    drain()
    for e in db.scalars(select(Event).where(Event.event_type == "auth")):
        e.timestamp -= timedelta(minutes=30)
    db.commit()
    pc.api.post(f"/incidents/{incident['id']}/confirm", {"reason": "Still quiet"})
    drain()
    assert pc.incident()["status"] == "RESOLVED"


def test_mistyping_your_own_password_opens_nothing(pc):
    pc.signins(*[(60 - i, "sam", "failure", True) for i in range(3)], (40, "sam", "success", True), ip="local")
    assert pc.incidents() == []


def test_the_same_record_sent_twice_counts_once(pc):
    row = {"id": "same-id", "at": utcnow().isoformat(), "user": "a", "source_ip": "local", "service": "x", "method": "p", "known_user": True, "outcome": "failure"}
    assert pc.call("POST", "/signins", {"items": [row]})["added"] == 1
    assert pc.call("POST", "/signins", {"items": [row]})["added"] == 0


def test_a_computer_learns_its_own_normal(pc, db):
    now = utcnow().replace(minute=30)
    who = pc.signins((1, "sam", "success", True))["added"]
    assert who == 1
    first = db.scalars(select(Event).where(Event.workspace_id == "ws-live")).one()
    for h in range(1, 90):
        for n in range(1 + h % 3):
            db.add(Event(id=f"evt-{h}-{n}", workspace_id="ws-live", source="t", source_event_id=f"{h}-{n}", source_type="observed_host", timestamp=now - timedelta(hours=h),
                         asset_id=first.asset_id, identity_id=first.identity_id, event_type="auth", action="login", outcome="success",
                         fields={"account": "sam", "source_ip": "local"}, content_hash="x"))
    db.commit()
    pc.signins((1, "sam", "success", True))
    assert not list(db.scalars(select(Detection).where(Detection.detector == "M-HOST-01")))
    pc.signins(*[(30, f"user{n}", "failure", False) for n in range(9)], ip="198.51.100.7")
    assert list(db.scalars(select(Detection).where(Detection.detector == "M-HOST-01")))


def test_a_silent_computer_is_shown_as_unknown_not_healthy(pc, db):
    (pc.folder / "a").write_text("1")
    pc.report()
    assert pc.api.get("/systems").json()["computers"][0]["health"] == "healthy"
    db.scalars(select(Sensor)).one().last_seen = utcnow() - timedelta(minutes=10)
    db.commit()
    tick(db)
    assert pc.api.get("/systems").json()["computers"][0] | {"state": "offline", "health": "unknown"} == pc.api.get("/systems").json()["computers"][0]


# ---- reading real log formats ------------------------------------------------------------------------

@pytest.mark.parametrize(("line", "want"), [
    ("Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2", ("webmaster", "173.234.31.186", "failure", False)),
    ("2026-03-01T10:00:00.123456+01:00 host sshd-session[12]: Accepted publickey for sam from 2001:db8::1 port 5000 ssh2: ED25519 SHA256:x", ("sam", "2001:db8::1", "success", True)),
    ("Mar  1 10:00:00 host gdm-password][99]: ignored", None),
    ("Mar  1 10:00:00 host sudo: pam_unix(sudo:auth): authentication failure; logname=sam uid=1000 euid=0 tty=/dev/pts/0 ruser=sam rhost=  user=sam", ("sam", "local", "failure", True)),
    ("Mar  1 10:00:00 host sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root", None),
    ("Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4 ", ("(not recorded)", "218.188.2.4", "failure", False)),
    ("Mar  1 10:00:00 host sshd[1]: Failed password for root from 9.9.9.9 from 1.2.3.4 port 1 ssh2", ("root from 9.9.9.9", "1.2.3.4", "failure", True)),
    # A stranger picks the user name, so these lines hold text that they wrote. It must not blame another address or fake a sign-in.
    ("Mar  1 10:00:00 host sshd[1]: Failed password for invalid user x from 9.9.9.9 port 22 from 1.2.3.4 port 1 ssh2", ("x from 9.9.9.9 port 22", "1.2.3.4", "failure", False)),
    ("Mar  1 10:00:00 host sshd[1]: Invalid user Accepted password for root from 9.9.9.9 port 22 from 1.2.3.4 port 1", None),
    ("Mar  1 10:00:00 host sshd[1]: Invalid user message repeated 99 times: [ Accepted password for root from 9.9.9.9 port 22 ssh2]", None),
    ("Mar  1 10:00:00 host mailer[1]: unknown user pam_unix(login:session): session opened for user root", None),
])
def test_log_lines(line, want):
    got = sensor_module.parse_syslog([line], datetime(2026, 12, 20, tzinfo=UTC))
    assert [(g["user"], g["source_ip"], g["outcome"], g["known_user"]) for g in got] == ([want] if want else [])


def test_repeated_messages_and_restarts_count_correctly(tmp_path):
    log = tmp_path / "auth.log"
    line = "Mar  1 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"
    log.write_text(line + "Mar  1 10:00:02 h sshd[1]: message repeated 3 times: [ Failed password for root from 1.2.3.4 port 1 ssh2]\n" + line)
    a = sensor_module.SignIns(str(log), datetime(2020, 1, 1, tzinfo=UTC))
    one = a._collect()
    log.write_text(log.read_text() + line)
    later = a._collect()
    fresh = sensor_module.SignIns(str(log), datetime(2020, 1, 1, tzinfo=UTC))._collect()
    assert len(one) == 5 and len(later) == 1 and len({i["id"] for i in one + later}) == 6
    assert {i["id"] for i in fresh} == {i["id"] for i in one + later}


def test_windows_records():
    rows = [{"r": 1, "id": 4625, "t": "2026-01-01T10:00:00.1234567Z", "u": "sam", "ip": "::ffff:10.0.0.9", "lt": "10"},
            {"r": 2, "id": 4624, "t": "2026-01-01T10:00:01.0000000Z", "u": "sam", "ip": "-", "lt": "2"},
            {"r": 3, "id": 4624, "t": "2026-01-01T10:00:01.0000000Z", "u": "SYSTEM", "ip": "-", "lt": "5"},
            {"r": 4, "id": 4624, "t": "2026-01-01T10:00:01.0000000Z", "u": "PC$", "ip": "-", "lt": "3"}]
    got = sensor_module.parse_windows(rows)
    assert [(g["user"], g["source_ip"], g["service"], g["outcome"]) for g in got] == [("sam", "10.0.0.9", "remote desktop", "failure"), ("sam", "local", "console", "success")]
    assert datetime.fromisoformat(got[0]["at"]).tzinfo


def test_the_public_log_benchmark_counts_what_it_says():
    lines = [f"Dec 10 07:{i // 60:02d}:{i % 60:02d} h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2" for i in range(12)]
    lines += ["Dec 10 08:00:00 h sshd[1]: Accepted password for sam from 5.6.7.8 port 1 ssh2", "Dec 10 08:00:00 h cron[1]: nothing"]
    r = measure("\n".join(lines).encode())
    assert (r["lines"], r["signin_lines"], r["signin_lines_parsed"], r["sources"], r["sources_flagged"]) == (14, 13, 13, 2, 1)


def test_the_fast_rule_alone_does_not_see_slow_guessing():  # R-HOST-04 is there for that
    class E:
        def __init__(self, m):
            self.timestamp, self.outcome = T0 + timedelta(minutes=m), "failure"
    assert host.scan([E(m * 2) for m in range(50)])[0] == []


# ---- GitHub -----------------------------------------------------------------------------------------

@pytest.fixture
def gh(monkeypatch):
    state = {"private": True, "protected": True, "seen": []}

    def answer(request: httpx.Request) -> httpx.Response:
        state["seen"].append(request.method)
        path = request.url.path.removeprefix("/repos/me/app")
        body = {"": {"private": state["private"], "default_branch": "main", "permissions": {"admin": True},
                     "security_and_analysis": {"secret_scanning": {"status": "enabled"}}},
                "/branches/main": {"protected": state["protected"]}, "/keys": [], "/hooks": [], "/collaborators": [{"login": "me"}],
                "/community/profile": {"files": {"security": None}}}.get(path)
        return httpx.Response(200 if body is not None else 404, json=body)
    monkeypatch.setattr(github, "client_factory", lambda: httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(answer)))
    return state


def test_a_repository_that_became_public_is_caught_and_rechecked(gh, db):
    api = Api("responder")
    api.post("/me/workspace", {"workspace_id": "ws-live"})
    repo = api.post("/repositories", {"repo": "https://github.com/me/app"}).json()
    assert api.post("/repositories", {"repo": "me/app"}).status_code == 409
    api.post(f"/repositories/{repo['asset_id']}/approve", {"reason": "As intended"})
    gh["private"] = False
    api.post(f"/repositories/{repo['asset_id']}/check")
    api.post(f"/repositories/{repo['asset_id']}/check")
    drain()
    items = api.get("/incidents").json()["items"]
    assert len(items) == 1 and "Visibility" in items[0]["impact"]
    api.post(f"/incidents/{items[0]['id']}/confirm", {"reason": "Fixed"})
    drain()
    assert api.get(f"/incidents/{items[0]['id']}").json()["status"] == "FAILED"
    api.post(f"/incidents/{items[0]['id']}/reopen", {"reason": "Really fixed now"})
    api.post(f"/incidents/{items[0]['id']}/investigate")
    drain()
    gh["private"] = True
    api.post(f"/incidents/{items[0]['id']}/confirm", {"reason": "Private again"})
    drain()
    assert api.get(f"/incidents/{items[0]['id']}").json()["status"] == "RESOLVED"
    assert set(gh["seen"]) == {"GET"}


@pytest.mark.parametrize("repo", ["../../user", "a/b/c", "evil.com/x y", "a/..", "@host/x"])
def test_repository_names_are_strict(repo):
    with pytest.raises(Exception, match="owner/name"):
        github.read(repo)


# ---- account and privacy settings -------------------------------------------------------------------

def test_guide_and_password(db):
    api = Api("viewer")
    assert api.get("/me").json()["guide_seen"] is False
    api.post("/me/guide")
    assert Api("viewer").get("/me").json()["guide_seen"] is True
    other = Api("viewer")
    assert api.post("/me/password", {"current": "wrong", "new": "a-longer-password"}).status_code == 403
    assert api.post("/me/password", {"current": "test-password-1", "new": "a-longer-password"}).status_code == 200
    assert other.get("/me").status_code == 401 and api.get("/me").status_code == 200
    Api("viewer", "a-longer-password")


def test_real_data_needs_its_own_opt_in_for_an_outside_model(monkeypatch):
    from app.ai import providers
    from app.config import get_settings

    class Outside:
        name = "anthropic"
    monkeypatch.setattr(providers, "override", Outside())
    assert providers.provider_for(True) is not None and providers.provider_for(False) is None
    monkeypatch.setattr(get_settings(), "ai_allow_live_data", True)
    assert providers.provider_for(False) is not None


def test_incident_evidence_stays_bounded_in_a_long_attack(pc, db):
    for r in range(4):
        pc.signins(*[(500 - r * 100 - i * 0.4, "root", "failure", False) for i in range(200)])
    n = db.scalars(select(Incident)).one()
    assert len(pc.api.get(f"/incidents/{n.id}/evidence").json()["events"]) < 250


# ---- accounts, ports and startup items -------------------------------------------------------------

def report_inventory(pc, **kw):
    body = {"accounts": ["me"], "ports": [22], "startup": [{"name": "/etc/cron.d/backup", "sha256": "a" * 64}], **kw}
    pc.call("POST", "/inventory", body)


def approve_inventory(pc):
    r = pc.api.post(f"/computers/{pc.id}/inventory/approve", {"reason": "This is how it should be"})
    assert r.status_code == 200, r.text


def test_new_account_port_and_startup_item_open_one_incident(pc):
    report_inventory(pc)
    report_inventory(pc, accounts=["me", "before-approval"])
    assert pc.incidents() == []
    report_inventory(pc)
    approve_inventory(pc)
    new = {"accounts": ["me", "intruder"], "ports": [22, 4444], "startup": [{"name": "/etc/cron.d/backup", "sha256": "b" * 64}]}
    report_inventory(pc, **new)
    report_inventory(pc, **new)  # still there a minute later: nothing is added
    inc = pc.incident()
    assert inc["incident_type"] == "host_inventory_change" and inc["severity"] == "high" and inc["evidence_count"] == 3
    drain()
    assert {"R-HOST-20", "R-HOST-21", "R-HOST-22"} == {d["detector"] for d in pc.api.get(f"/incidents/{inc['id']}/evidence").json()["detections"]}
    assert pc.api.get("/systems").json()["computers"][0]["inventory"]["new"] == 3


def test_a_part_that_cannot_be_read_is_not_seen_as_empty(pc):
    report_inventory(pc, ports=None)
    approve_inventory(pc)
    report_inventory(pc, accounts=None, ports=[22, 80])
    report_inventory(pc, ports=[22, 80])
    assert pc.incidents() == []
    report_inventory(pc, ports=[22, 80, 4444])
    assert "port 4444" in pc.incident()["impact"]


def test_an_inventory_incident_closes_only_when_the_item_is_gone(pc):
    report_inventory(pc)
    approve_inventory(pc)
    report_inventory(pc, accounts=["me", "intruder"])
    drain()
    inc = pc.incident()
    pc.api.post(f"/incidents/{inc['id']}/confirm", {"reason": "Disabled it"})
    drain()
    assert pc.incident()["status"] == "FAILED"
    report_inventory(pc)
    pc.api.post(f"/incidents/{inc['id']}/reopen", {"reason": "Now it is really gone"})
    pc.api.post(f"/incidents/{inc['id']}/investigate")
    drain()
    pc.api.post(f"/incidents/{inc['id']}/confirm", {"reason": "Disabled it"})
    drain()
    assert pc.incident()["status"] == "RESOLVED"


def test_accepting_covers_only_what_the_incident_showed(pc):
    report_inventory(pc)
    approve_inventory(pc)
    report_inventory(pc, ports=[22, 8080])
    drain()
    inc = pc.incident()
    pc.beat()
    assert pc.api.post(f"/incidents/{inc['id']}/accept", {"reason": "My web server"}).json()["status"] == "DISMISSED"
    report_inventory(pc, ports=[22, 8080, 4444])
    assert "port 4444" in pc.incidents()[0]["impact"] and "8080" not in pc.incidents()[0]["impact"]


def test_the_sensor_reads_this_computer_and_the_formats_of_the_others(tmp_path, monkeypatch):
    got = sensor_module.Inventory().read()
    assert "root" in got["accounts"] and isinstance(got["ports"], list) and isinstance(got["startup"], list)
    header = "  sl  local_address rem_address   st\n"
    v4 = header + "   0: 00000000:0016 00000000:0000 0A 0\n   1: 0100007F:1F90 00000000:0000 0A 0\n   2: 0A00000A:9C40 0B00000A:01BB 01 0\n"
    v6 = header + f"   0: {'0' * 32}:0050 {'0' * 32}:0000 0A 0\n   1: {'0' * 24}01000000:0277 {'0' * 32}:0000 0A 0\n"
    assert sensor_module.parse_proc_tcp(v4) == {22} and sensor_module.parse_proc_tcp(v6) == {80}
    windows = "  Proto  Lokale Adresse  Remoteadresse  Status\n  TCP    0.0.0.0:135  0.0.0.0:0  ABHÖREN\n  TCP    127.0.0.1:5040  0.0.0.0:0  ABHÖREN\n  TCP    [::]:445  [::]:0  ABHÖREN\n  TCP    10.0.0.2:50000  1.2.3.4:443  HERGESTELLT\n"
    assert sensor_module.parse_netstat(windows) == {135, 445}
    assert sensor_module.parse_lsof("p1\nn*:5000\nn127.0.0.1:631\nn[::1]:631\n") == {5000}


def test_a_changed_service_link_counts_as_a_changed_startup_item(tmp_path, monkeypatch):
    monkeypatch.setitem(sensor_module._STARTUP_DIRS, "Linux", [str(tmp_path)])
    (tmp_path / "a.service").symlink_to("/usr/lib/one")
    before = sensor_module.Inventory("Linux").startup()
    (tmp_path / "a.service").unlink()
    (tmp_path / "a.service").symlink_to("/usr/lib/two")
    after = sensor_module.Inventory("Linux").startup()
    assert before[0]["name"] == after[0]["name"] and before[0]["sha256"] != after[0]["sha256"]
