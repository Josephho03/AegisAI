"""The lab must protect itself even if the control plane is wrong."""

import pytest
from fastapi.testclient import TestClient

from service.main import create_app
from service.store import LabError, LabStore


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(str(tmp_path), {"read": "r", "execute": "e", "scenario": "s"}))


def action(**over):
    return {"action": "LAB_RESTORE_APPROVED_CONFIG", "target": "cfg-portal", "baseline_id": "base-cfg-portal-v1",
            "expected_state_hash": "x", "idempotency_key": "key-00001", **over}


def test_capabilities_are_separate(client):
    for token in ("", "r", "s"):
        assert client.post("/actions", json=action(), headers={"X-Lab-Token": token}).status_code == 401
    assert client.post("/scenarios/reset", headers={"X-Lab-Token": "e"}).status_code == 401
    assert client.get("/state", headers={"X-Lab-Token": "e"}).status_code == 401


def test_stale_state_and_bad_targets_are_refused(client):
    h = {"X-Lab-Token": "e"}
    assert client.post("/actions", json=action(), headers=h).json()["code"] == "stale_state"
    assert client.post("/actions", json=action(target="cfg-nope"), headers=h).status_code == 404
    assert client.post("/actions", json=action(target="../../etc/passwd"), headers=h).status_code == 422
    assert client.post("/actions", json=action(action="RUN_SHELL"), headers=h).status_code == 422
    assert client.post("/actions", json=action(path="/tmp/x"), headers=h).status_code == 422


def test_same_key_acts_once(client):
    h = {"X-Lab-Token": "e"}
    state = client.get("/state/account:acct-devin", headers={"X-Lab-Token": "r"}).json()["state_hash"]
    body = {"action": "LAB_SUSPEND_TEST_ACCOUNT", "target": "acct-devin", "expected_state_hash": state, "idempotency_key": "key-00002"}
    first, second = (client.post("/actions", json=body, headers=h).json() for _ in range(2))
    assert not first["replayed"] and second["replayed"] and first["snapshot_id"] == second["snapshot_id"]
    undone = client.post("/rollback", json={"snapshot_id": first["snapshot_id"], "idempotency_key": "key-00003"}, headers=h).json()
    assert undone["post_state_hash"] == state


def test_symlinked_fixture_is_refused(tmp_path):
    from pathlib import Path
    approved = Path(__file__).parent.parent / "fixtures" / "approved"
    store = LabStore(tmp_path / "d", approved)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    path = store.live / "portal-config.json"
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(LabError, match="symlink"):
        store.write_live("cfg-portal", b"x")
    assert outside.read_text() == "keep"


def test_reads_stay_consistent_while_the_lab_changes(client):
    """Regression: unlocked reads on the shared connection crashed or saw half of a reset."""
    from concurrent.futures import ThreadPoolExecutor

    approved = client.get("/state", headers={"X-Lab-Token": "r"}).json()["state_hash"]

    def read(_: int) -> tuple[int, str]:
        r = client.get("/state", headers={"X-Lab-Token": "r"})
        return r.status_code, r.json()["state_hash"]

    def reset(_: int) -> tuple[int, str]:
        r = client.post("/scenarios/reset", headers={"X-Lab-Token": "s"})
        return r.status_code, r.json()["state_hash"]

    with ThreadPoolExecutor(12) as pool:
        results = list(pool.map(lambda i: reset(i) if i % 8 == 0 else read(i), range(240)))
    assert set(results) == {(200, approved)}
