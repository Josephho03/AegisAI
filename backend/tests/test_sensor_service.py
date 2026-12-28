"""The sensor in the background: starting with the computer, one at a time, saying goodbye, and being missed when it does not."""

import importlib.util
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conftest import Api, drain
from sqlalchemy import select
from test_ai import Stub, finding
from test_real_systems import Computer, approve_action, changed, sensor_module

from app.ai import providers
from app.jobs import queue
from app.jobs.worker import run_once, tick
from app.models import ActivityEvent, Detection, Sensor
from app.recovery import verifier
from app.util import utcnow

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(verifier, "SETTLE_SECONDS", 0.0)


@pytest.fixture
def pc(tmp_path):
    return Computer(tmp_path)


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- starting with the computer ---------------------------------------------------------------------

def autostart(tmp_path, system, admin=False, exists=(), says=""):
    ran, started = [], []
    (tmp_path / "state").mkdir(exist_ok=True)

    def run(command):
        ran.append(command)
        if command[:2] == ["schtasks", "/Query"] and "task" not in exists:
            raise OSError("not found")
        return says
    return sensor_module.Autostart(system, tmp_path, tmp_path / "state", tmp_path / "aegis_sensor.py", sys.executable, admin, run, started.append), ran, started


def test_a_windows_task_never_gets_administrator_rights(tmp_path):
    """Any program of the same person can change the sensor's file, so a task with those rights would hand them out."""
    entry, ran, started = autostart(tmp_path, "Windows", admin=True, says="added\r\n")
    text = entry.install(True)
    line = ran[0][-1]
    assert "Register-ScheduledTask -TaskName 'AegisAI sensor'" in line and "--allow-restore" in line and "-Force" in line
    assert "-RunLevel Limited" in line and "Highest" not in line and "S-1-5-32-573" in line
    assert "restart" in text and not entry.file.exists() and started == []


@pytest.mark.parametrize(("said", "taken_back"), [("added", True), ("there", False), ("refused", False)])
def test_uninstall_takes_back_only_what_install_gave(tmp_path, said, taken_back):
    entry, ran, _ = autostart(tmp_path, "Windows", admin=True, exists=("task",), says=said)
    assert ("stay hidden" in entry.install(False)) is (said == "refused")
    ran.clear()
    entry.joined.exists() and entry.joined.write_text("'; Start-Process calc; '")  # what stands in the file is never used
    assert "no longer" in entry.uninstall()
    removed = [c[-1] for c in ran if "Remove-LocalGroupMember" in c[-1]]
    assert bool(removed) is taken_back and "calc" not in "".join(removed) and not entry.joined.exists()


def test_windows_without_administrator_rights_uses_the_startup_folder_and_says_what_is_missing(tmp_path):
    entry, ran, started = autostart(tmp_path, "Windows")
    text = entry.install(False)
    assert entry.file.parent.name == "Startup" and "aegis_sensor.py" in entry.file.read_text() and "--allow-restore" not in entry.file.read_text()
    assert started[0][1:] == [str(tmp_path / "aegis_sensor.py"), "--state", str(tmp_path / "state")] and "administrator" in text
    assert entry.installed()
    assert "no longer" in entry.uninstall() and not entry.file.exists() and not entry.installed()


@pytest.mark.parametrize(("system", "first"), [("Linux", "systemctl"), ("Darwin", "launchctl")])
def test_mac_and_linux_get_one_file_in_the_persons_own_folder(tmp_path, system, first):
    entry, ran, _ = autostart(tmp_path, system)
    assert not entry.installed() and "was not set" in entry.uninstall()
    entry.install(True)
    assert entry.installed() and "--allow-restore" in entry.file.read_text() and all(c[0] == first for c in ran)
    if system == "Darwin":
        import plistlib
        assert plistlib.loads(entry.file.read_bytes())["ProgramArguments"][0] == sys.executable
    entry.uninstall()
    assert not entry.file.exists()


def test_removing_a_task_without_the_rights_says_how(tmp_path):
    entry, _, _ = autostart(tmp_path, "Windows", exists=("task",))

    def refuse(command):
        if "/Delete" in command:
            raise OSError("Access is denied.")
        return ""
    entry.run = refuse
    assert "Run as administrator" in entry.uninstall()


def test_windows_hiding_its_log_is_never_read_as_a_quiet_day():
    quiet = sensor_module._WIN_SCRIPT
    assert quiet.index("NoMatchingEventsFound") < quiet.index("-MaxEvents 1;'[]'")  # one record must be readable before it says "nothing"


def test_windows_hiding_its_log_says_what_to_do(monkeypatch):
    words = iter(["hidden", "The service is not running"])

    def refuse(_):
        raise OSError(next(words))
    monkeypatch.setattr(sensor_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sensor_module, "_run", refuse)
    reader = sensor_module.SignIns(None, utcnow())
    for shown in ("Run as administrator", "The service is not running"):
        assert reader.read() == [] and shown in reader.error and "hidden" not in reader.error
    assert len(sensor_module._WIN_HIDDEN) < 200  # the page shows it whole


# ---- the real program, as its owner starts it ----------------------------------------------------------

class FakeServer(BaseHTTPRequestHandler):
    calls: list = []

    def _answer(self):
        size = int(self.headers.get("Content-Length") or 0)
        self.calls.append((self.path.removeprefix("/api/v1/sensor"), json.loads(self.rfile.read(size) or b"null")))
        body = json.dumps({"key": "k" * 40, "ok": True, "approved": [], "tasks": []}).encode()
        time.sleep(0.2 if "tasks" in self.path else 0)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = _answer

    def log_message(self, *_):
        pass


@pytest.fixture
def server():
    FakeServer.calls = []
    made = HTTPServer(("127.0.0.1", 0), FakeServer)
    from socketserver import ThreadingMixIn
    made.__class__ = type("S", (ThreadingMixIn, HTTPServer), {"daemon_threads": True})
    threading.Thread(target=made.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{made.server_port}"
    made.shutdown()


def seen(path, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if any(p == path for p, _ in FakeServer.calls):
            return True
        time.sleep(0.05)
    return False


def test_one_sensor_at_a_time_it_keeps_a_log_and_says_goodbye(server, tmp_path):
    (tmp_path / "w").mkdir()
    base = [sys.executable, str(ROOT / "sensor" / "aegis_sensor.py"), "--state", str(tmp_path / "state"), "--no-inventory", "--interval", "0.2", "--log-file", os.devnull]
    first = subprocess.Popen([*base, "--server", server, "--enroll", "code-for-the-test", "--watch", str(tmp_path / "w")], stdout=subprocess.PIPE, text=True)
    try:
        assert seen("/files")
        assert next(b for p, b in FakeServer.calls if p == "/heartbeat")["autostart"] is False
        second = subprocess.run([*base], capture_output=True, text=True, timeout=20)
        assert second.returncode != 0 and "already running" in second.stderr
        first.send_signal(signal.SIGTERM)
        assert first.wait(timeout=15) == 0 and seen("/goodbye", 1)
    finally:
        first.kill()
    log = (tmp_path / "state" / "sensor.log").read_text()
    assert "This computer is connected" in log and "Stopped." in log and "k" * 40 not in log


def test_a_remembered_folder_that_is_not_there_yet_is_not_reported_as_deleted(server, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "sensor.json").write_text(json.dumps({"server": server, "key": "k" * 40, "folders": [str(tmp_path / "usb")]}))
    run = subprocess.Popen([sys.executable, str(ROOT / "sensor" / "aegis_sensor.py"), "--state", str(state), "--no-inventory", "--log-file", os.devnull], stdout=subprocess.PIPE, text=True)
    try:
        assert "not there yet" in run.stdout.readline() and FakeServer.calls == []
    finally:
        run.kill()


# ---- what the server makes of it ------------------------------------------------------------------------

def notes(db, word):
    return [a.message for a in db.scalars(select(ActivityEvent).where(ActivityEvent.kind == "sensor", ActivityEvent.message.contains(word)))]


def test_silence_without_goodbye_is_noticed_once_and_ends_when_it_answers(pc, db):
    row = db.get(Sensor, pc.id)
    row.last_seen = utcnow() - timedelta(minutes=10)
    db.commit()
    tick(db)
    tick(db)
    view = pc.api.get("/systems").json()["computers"][0]
    assert view["silent_since"] and view["state"] == "offline" and len(notes(db, "went silent")) == 1
    pc.beat()
    view = pc.api.get("/systems").json()["computers"][0]
    assert view["silent_since"] is None and view["state"] == "online" and len(notes(db, "answers again")) == 1


def test_a_sensor_that_said_goodbye_is_not_missed(pc, db):
    pc.beat(autostart=True)
    pc.call("POST", "/goodbye", {})
    db.get(Sensor, pc.id).last_seen = utcnow() - timedelta(minutes=10)
    db.commit()
    tick(db)
    view = pc.api.get("/systems").json()["computers"][0]
    assert view["stopped_at"] and view["silent_since"] is None and view["autostart"] is True and notes(db, "went silent") == []


# ---- patient and spread-out guessing ----------------------------------------------------------------------

def titles(db):
    return {d.detector for d in db.scalars(select(Detection))}


def test_patient_guessing_is_caught_after_twenty_tries(pc, db):
    pc.signins(*[(3600 * 20 - n * 3400, "root", "failure", True) for n in range(19)])
    drain()
    assert titles(db) == set() and pc.incidents() == []
    pc.signins((60, "root", "failure", True))
    drain()
    assert titles(db) == {"R-HOST-04"}
    assert pc.incident()["incident_type"] == "login_attack"


def test_one_account_from_many_addresses_is_caught(pc, db):
    for n in range(4):
        pc.signins((600 - n * 60, "admin", "failure", True), ip=f"198.51.100.{n + 1}")
    drain()
    assert titles(db) == set()
    pc.signins((60, "admin", "failure", True), ip="198.51.100.9")
    drain()
    assert titles(db) == {"R-HOST-05"}


def test_a_person_mistyping_at_the_keyboard_all_day_is_left_alone(pc, db):
    pc.signins(*[(80000 - n * 3000, "me", "failure", True) for n in range(25)], ip="local")
    drain()
    assert titles(db) == set()


# ---- the plan does not wait for the model --------------------------------------------------------------------

def test_the_repair_is_ready_before_the_model_has_said_a_word(pc, db):
    asked = []

    def slow(prompt):
        asked.append(prompt)
        return finding(summary="The model's own words")
    providers.override = Stub(Investigation=slow)
    (pc.folder / "config.ini").write_text("safe=1")
    pc.report()
    pc.approve_all()
    (pc.folder / "config.ini").write_text("hacked")
    pc.report()
    while run_once("fast"):
        pass
    run_once("slow")  # the investigation itself: rules and runbook only
    before = pc.incident()
    assert asked == [] and before["status"] == "AWAITING_APPROVAL" and before["explaining"] and before["finding"]["is_fallback"]
    with pc:
        approve_action(pc, before)  # drains the queue, so the model gets its turn here too
    after = pc.incident()
    assert after["status"] == "RESOLVED" and asked and after["finding"]["body"]["summary"] == "The model's own words" and not after["explaining"]
    assert len(after["plans"]) == 1 and after["plans"][0]["origin"] == "runbook"


def test_a_model_that_fails_leaves_the_template_and_says_why(pc):
    providers.override = Stub()
    incident = changed(pc)
    assert incident["finding"]["is_fallback"] and "timed out" in incident["finding"]["grounding"]["provider_error"] and incident["finding_history"] == 1
    assert "explain" in queue.SLOW


# ---- hardening --------------------------------------------------------------------------------------------

def test_two_step_keys_are_unreadable_in_the_database(db, monkeypatch):
    from app import seed as seed_module
    from app.auth import sealed
    from app.config import get_settings
    from app.models import User
    api = Api("analyst")
    key = api.post("/me/second-factor").json()["key"]
    me = db.scalar(select(User).where(User.email == "analyst@aegis.local"))
    assert key not in me.totp_secret and sealed.unseal(me.totp_secret) == key
    me.totp_secret = key  # as an older version stored it
    db.commit()
    monkeypatch.setattr(get_settings(), "secret_key", "a-new-key-from-the-setup-script")
    seed_module.seed(db)
    db.refresh(me)
    assert key not in me.totp_secret and sealed.unseal(me.totp_secret) == key
    monkeypatch.setattr(get_settings(), "secret_key", "someone-changed-it")
    with pytest.raises(Exception, match="AEGIS_SECRET_KEY"):
        sealed.unseal(me.totp_secret)


def test_a_key_made_before_the_setting_existed_still_opens(monkeypatch):
    from app.auth import sealed
    from app.config import get_settings
    old = sealed.seal("ABC")
    monkeypatch.setattr(get_settings(), "secret_key", "added-later")
    assert sealed.unseal(old) == "ABC"


def test_an_edited_history_is_noticed_without_anyone_asking(db):
    from sqlalchemy import text

    from app.jobs.worker import check_history
    check_history(db)
    assert db.scalar(select(ActivityEvent).where(ActivityEvent.kind == "audit.broken")) is None
    db.execute(text("SET LOCAL session_replication_role = replica"))  # someone with full control of the database gets around the trigger
    db.execute(text("UPDATE audit_events SET actor = 'nobody' WHERE id = (SELECT min(id) FROM audit_events)"))
    db.commit()
    check_history(db)
    assert db.scalar(select(ActivityEvent).where(ActivityEvent.kind == "audit.broken"))


def test_false_alarms_are_counted_for_the_rule_that_caused_them(pc):
    incident = changed(pc)
    pc.api.post(f"/incidents/{incident['id']}/dismiss", {"reason": "I edited this myself", "verdict": "nonsense"}, expect=422)
    pc.api.post(f"/incidents/{incident['id']}/dismiss", {"reason": "I edited this myself", "verdict": "false_alarm"}, expect=200)
    rule = next(r for r in pc.api.get("/rules").json()["built_in"] if r["id"] == "R-HOST-10")
    assert rule["quality"] == {"incidents": 1, "false_alarms": 1, "expected": 0}
    pc.api.post(f"/incidents/{incident['id']}/reopen", {"reason": "Looked again"}, expect=200)
    assert next(r for r in pc.api.get("/rules").json()["built_in"] if r["id"] == "R-HOST-10")["quality"]["false_alarms"] == 0


def test_setup_adds_what_is_new_and_keeps_what_is_yours(tmp_path):
    setup = script("setup_env")
    (tmp_path / ".env.example").write_text("# one\nPOSTGRES_PASSWORD=\n\n# Encrypts.\n# Keep it.\nAEGIS_SECRET_KEY=\nWEB_PORT=8080\n")
    assert "Created" in setup.main(tmp_path)
    (tmp_path / ".env").write_text("POSTGRES_PASSWORD=mine\nWEB_PORT=9999")
    said = setup.main(tmp_path)
    text = (tmp_path / ".env").read_text()
    assert "AEGIS_SECRET_KEY" in said and text.startswith("POSTGRES_PASSWORD=mine\nWEB_PORT=9999\n") and "# Keep it." in text
    assert len(next(x for x in text.splitlines() if x.startswith("AEGIS_SECRET_KEY=")).partition("=")[2]) > 30 and "mine" not in said
    assert "up to date" in setup.main(tmp_path)


def test_two_backups_in_the_same_second_are_two_files(tmp_path, monkeypatch):
    """The copy made before a restore once took the name of the backup that was being restored, and replaced it."""
    backup, made = script("backup"), iter([b"PGDMP first", b"PGDMP second", b"PGDMP third"])
    monkeypatch.setattr(backup, "ROOT", tmp_path)
    monkeypatch.setattr(backup.time, "strftime", lambda _: "2026-01-01-000000")
    monkeypatch.setattr(backup, "compose", lambda *_, stdout: stdout.write(next(made)) and 0)
    for note in ("", "", "-before-restore"):
        backup.save(note)
    assert {p.name: p.read_bytes()[6:] for p in (tmp_path / "backups").iterdir()} == {
        "aegis-2026-01-01-000000.dump": b"first", "aegis-2026-01-01-000000-2.dump": b"second", "aegis-2026-01-01-000000-before-restore.dump": b"third"}


def test_a_restore_refuses_a_file_that_is_no_backup(tmp_path):
    backup = script("backup")
    (tmp_path / "x.dump").write_text("hello")
    with pytest.raises(SystemExit, match="not a backup"):
        backup.restore(tmp_path / "x.dump")
