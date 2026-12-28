"""Mystery drills and self-made attacks."""

import json

import pytest
from conftest import Api, drain
from sqlalchemy import select

from app.detection.attack import BY_ID as DETECTORS
from app.incidents import drills
from app.incidents.scenarios import BY_ID
from app.models import Detection, LabRun
from app.util import DomainError
from service import scenarios as lab_moves


def test_the_app_and_the_lab_agree_on_every_move_and_limit():
    ours = {m.id: {n: (low, high) for n, (low, high, _, _) in m.params.items()} for m in drills.MOVES.values()}
    assert ours == {name: limits for name, (_, limits) in lab_moves.MOVES.items()}
    assert lab_moves.MAX_STEPS == drills.MAX_STEPS
    for preset in drills.PRESETS:
        assert drills.check_steps(preset["steps"]) == preset["steps"]
        lab_moves.check_steps(preset["steps"])


# ---- mystery ---------------------------------------------------------------------------------------

def hide(api, monkeypatch, attack, seed=5):
    monkeypatch.setattr(drills, "pick", lambda blocked: attack)
    monkeypatch.setattr(drills, "dice", lambda: seed)
    run = api.post("/lab/drills/mystery").json()
    drain()
    return run["id"]


@pytest.mark.parametrize("attack", drills.BEST)
def test_a_mystery_stays_hidden_until_answered_and_is_then_detected(as_role, db, monkeypatch, attack):
    api = as_role("responder")
    run_id = hide(api, monkeypatch, attack)
    log = api.get(f"/lab/drills/{run_id}").json()
    assert log["status"] == "solving" and len(log["events"]) >= 15 and not any(e["hostile"] for e in log["events"])
    assert [e["timestamp"] for e in log["events"]] == sorted(e["timestamp"] for e in log["events"])
    # No page may give it away while the person is still thinking.
    everything = json.dumps([log, api.get(f"/lab/runs/{run_id}").json(), api.get("/lab/runs").json(), api.get("/lab/drills").json()["board"],
                             api.get("/incidents").json(), api.get("/overview").json(), api.get("/audit").json()])
    assert attack not in everything and BY_ID[attack].title not in everything and "step_of" not in everything
    assert api.get("/lab/scenarios").json()["state"] is None and db.scalar(select(Detection.id).where(Detection.lab_run_id == run_id)) is None

    config = db.get(LabRun, run_id).config
    first = min((e for e in log["events"] if e["source_event_id"] in config["attack"]), key=lambda e: e["timestamp"])
    out = api.post(f"/lab/drills/{run_id}/answer", {"attack": attack, "event_id": first["id"], "response": drills.BEST[attack][0]}).json()
    assert out["result"]["score"] == 100 and out["hidden"] == attack, out["result"]
    drain()
    done = api.get(f"/lab/runs/{run_id}").json()
    assert done["status"] == "completed" and BY_ID[attack].detectors[0] in {d["detector"] for d in done["detections"]}
    assert done["incident"] and any(e["hostile"] for e in api.get(f"/lab/drills/{run_id}").json()["events"])
    board = api.get("/lab/drills").json()["board"]
    assert (board["points"], board["rank"], board["solved"]) == (100, "Trainee", [attack])


def test_hints_cost_points_and_a_wrong_answer_earns_little(as_role, monkeypatch):
    api = as_role("responder")
    run_id = hide(api, monkeypatch, "LAB-09")
    for left in (2, 1, 0):
        assert api.post(f"/lab/drills/{run_id}/hint").json()["hints_left"] == left
    api.post(f"/lab/drills/{run_id}/hint", expect=409)
    quiet = next(e for e in api.get(f"/lab/drills/{run_id}").json()["events"] if e["event_type"] == "network")
    out = api.post(f"/lab/drills/{run_id}/answer", {"attack": "LAB-01", "event_id": quiet["id"], "response": "revoke"}).json()
    assert [p["points"] for p in out["result"]["parts"]] == [0, 0, 25] and out["result"]["score"] == 0  # 25 minus three hints, never below 0
    api.post(f"/lab/drills/{run_id}/answer", {"attack": "LAB-09"}, expect=409)


def test_only_the_player_answers_and_a_reset_drops_the_mystery(as_role, monkeypatch):
    api = as_role("responder")
    run_id = hide(api, monkeypatch, "LAB-06")
    as_role("admin").post(f"/lab/drills/{run_id}/answer", {"attack": "LAB-06"}, expect=403)
    api.post("/lab/runs", {"scenario": "LAB-02"}, expect=409)
    api.post("/lab/drills/mystery", expect=409)
    api.post("/lab/reset", {"confirm": "RESET"})
    drain()
    assert api.get(f"/lab/runs/{run_id}").json()["status"] == "abandoned"
    assert api.get("/lab/drills").json()["board"]["played"] == 0
    api.post("/lab/drills/mystery")


def test_mysteries_are_for_the_lab_and_for_people_who_may_run_it(as_role):
    as_role("viewer").post("/lab/drills/mystery", expect=403)
    as_role("viewer").post("/lab/drills/custom", {"steps": [{"move": "skim"}]}, expect=403)


# ---- build your own --------------------------------------------------------------------------------

def attack(api, steps, **more):
    run = api.post("/lab/drills/custom", {"steps": steps, **more}).json()
    drain()
    return api.get(f"/lab/runs/{run['id']}").json()


@pytest.mark.parametrize("steps", [
    [], [{"move": "wait", "minutes": 5}], [{"move": "guess", "tries": 5}], [{"move": "guess", "tries": 5, "minutes": 1, "host": "10.0.0.1"}],
    [{"move": "guess", "tries": 41, "minutes": 1}], [{"move": "guess", "tries": True, "minutes": 1}], [{"move": "shell"}], [{"move": "skim"}] * 9])
def test_only_known_moves_within_their_limits_are_accepted(as_role, steps):
    as_role("responder").post("/lab/drills/custom", {"steps": steps}, expect=422)


def test_the_report_shows_which_step_was_seen_and_which_was_not(as_role):
    run = attack(as_role("responder"), [{"move": "guess", "tries": 12, "minutes": 240}, {"move": "wait", "minutes": 30}, {"move": "weaken", "settings": 2}])
    report = run["report"]
    assert (report["seen"], report["total"]) == (1, 2)
    slow, pause, loud = report["steps"]
    assert slow["caught_by"] == [] and slow["rule"]["threshold"] == 12 and pause["quiet"] and loud["caught_by"][0]["id"] == "R-CFG-01"
    assert report["first_alert_s"] >= 4 * 3600 and report["lasted_s"] >= report["first_alert_s"]
    assert [i["incident_type"] for i in run["incidents"]] == ["config_drift"]


@pytest.mark.parametrize("preset", drills.PRESETS, ids=lambda p: p["id"])
def test_every_ready_made_attack_runs(as_role, preset):
    run = attack(as_role("responder"), preset["steps"])
    assert run["status"] == "completed" and run["error"] == "" and run["report"]["total"] == sum(s["move"] != "wait" for s in preset["steps"])
    if preset["id"] == "loud":
        assert run["report"]["seen"] == run["report"]["total"]
    if preset["id"] == "slow":
        assert run["report"]["seen"] == 0 and run["incidents"] == [] and all(s["tip"] for s in run["report"]["steps"])  # patience beats every built-in rule


@pytest.mark.parametrize("step", [
    {"move": "guess", "tries": 12, "minutes": 240}, {"move": "guess", "tries": 5, "minutes": 40}, {"move": "spray", "accounts": 7, "minutes": 200},
    {"move": "spray", "accounts": 4, "minutes": 3}, {"move": "push", "prompts": 9, "minutes": 180}, {"move": "push", "prompts": 3, "minutes": 1},
    {"move": "collect", "reads": 12, "minutes": 180}, {"move": "upload", "megabytes": 40, "minutes": 60}, {"move": "upload", "megabytes": 480, "minutes": 240}],
    ids=lambda s: "-".join(str(v) for v in s.values()))
def test_the_rule_it_suggests_really_catches_what_slipped_past(as_role, step):
    api, admin = as_role("responder"), as_role("admin")
    first = attack(api, [step])["report"]["steps"][0]
    assert first["caught_by"] == [] and first["rule"], first
    admin.post("/rules", {**first["rule"], "severity": "medium", "technique": None, "opens_incident": False})
    api.post("/lab/reset", {"confirm": "RESET"})
    drain()
    again = attack(api, [step])["report"]
    assert [c["own"] for c in again["steps"][0]["caught_by"]] == [True] and again["seen"] == 1


def test_a_lab_that_is_in_use_refuses_an_overlapping_attack(as_role):
    api = as_role("responder")
    attack(api, [{"move": "weaken", "settings": 3}])
    api.post("/lab/drills/custom", {"steps": [{"move": "weaken", "settings": 1}]}, expect=409)
    assert attack(api, [{"move": "skim"}])["report"]["seen"] == 1  # another part of the company is free


def test_the_lab_itself_refuses_a_bad_step_too():
    from app.lab_client import LabClient
    with pytest.raises(DomainError):
        LabClient().trigger("CUSTOM", "run_x", 1, False, steps=[{"move": "guess", "tries": 500, "minutes": 1}], paced=True)


def test_every_detector_a_report_can_name_is_known():
    assert all(d in DETECTORS for s in BY_ID.values() for d in s.detectors)


def test_the_picture_on_the_overview_plays_only_what_was_recorded(db):
    api = Api("responder")
    before = api.get("/scene").json()
    assert before["incidents"] == [] and {s["id"] for s in before["systems"]} >= {"asset-identity", "asset-checkout"}
    run = api.post("/lab/runs", {"scenario": "LAB-07", "mode": "rule_only", "seed": 3}, expect=202).json()
    drain()
    after = api.get("/scene").json()
    detail = api.get(f"/lab/runs/{run['id']}").json()
    assert detail["incidents"][0]["asset_ids"] == ["asset-identity"]
    i = after["incidents"][0]
    assert i["assets"] == ["asset-identity"] and i["to"] is None and not i["resolved"] and i["from"] <= after["to"]
    known = {e["id"] for e in detail["events"]}
    evidence = {x for d in detail["detections"] for x in d["event_ids"]}
    assert {e["id"] for e in after["events"] if e["hostile"]} == evidence and evidence <= known
    assert [e["at"] for e in after["events"]] == sorted(e["at"] for e in after["events"]) and after["total"] >= len(after["events"])
    api.post(f"/incidents/{i['id']}/dismiss", {"reason": "Only a drill"}, expect=200)
    assert api.get("/scene").json()["incidents"][0]["to"] is not None
