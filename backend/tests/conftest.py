from __future__ import annotations

import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TMP = Path(tempfile.mkdtemp(prefix="aegis-test-"))
TOKENS = {"read": "test-read", "execute": "test-exec", "scenario": "test-scenario"}
os.environ.update({
    "AEGIS_DATABASE_URL": os.environ.get("AEGIS_TEST_DATABASE_URL", "postgresql+psycopg://aegis:aegis@127.0.0.1:5432/aegis_test"),
    "AEGIS_DEMO_MODE": "true", "AEGIS_DEMO_PASSWORD": "test-password-1", "AEGIS_AI_PROVIDER": "offline",
    "AEGIS_ARTIFACTS_DIR": str(TMP / "artifacts"), "AEGIS_RESULTS_DIR": str(TMP / "results"),
    **{f"AEGIS_LAB_{k.upper()}_TOKEN": v for k, v in TOKENS.items()},
})

import pytest  # noqa: E402
from alembic.config import Config  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

import app.ai.providers as providers  # noqa: E402
import app.auth.service as auth  # noqa: E402
import app.lab_client as lab_client  # noqa: E402
import app.seed as seed_module  # noqa: E402
from alembic import command  # noqa: E402
from app.auth.service import limiter  # noqa: E402
from app.db import Base, engine, session_factory  # noqa: E402
from app.jobs.worker import run_once  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Asset, Identity, Membership, Policy, User, Workspace  # noqa: E402
from app.policies.gateway import DEFAULT_POLICY  # noqa: E402
from app.seed import seed  # noqa: E402
from app.util import new_id, utcnow  # noqa: E402
from service.main import create_app as create_lab  # noqa: E402

# Real Argon2, cheap cost: hashing strength is not what these tests measure.
hasher = auth.hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
seed_module.hasher = hasher

lab_app = create_lab(str(TMP / "lab"), TOKENS)
lab_http = TestClient(lab_app, base_url="http://lab")


@pytest.fixture(scope="session", autouse=True)
def schema():
    """Real Postgres, real migrations: tables are never created from the models."""
    with engine().begin() as c:
        c.execute(text("DROP SCHEMA IF EXISTS fresh CASCADE; DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")
    lab_client.client_factory = lambda: lab_http
    yield


@pytest.fixture(autouse=True)
def clean(schema):
    limiter.clear()
    providers.override = None
    lab_app.state.store.reset()
    tables = [t.name for t in Base.metadata.sorted_tables]
    with engine().begin() as c:
        c.execute(text(f"TRUNCATE {', '.join(tables)} RESTART IDENTITY CASCADE"))
        ready = c.scalar(text("SELECT to_regclass('fresh.workspaces')")) is not None
        for name in tables if ready else []:  # every test starts from the same first setup, copied inside the database
            c.execute(text(f"INSERT INTO public.{name} OVERRIDING SYSTEM VALUE SELECT * FROM fresh.{name}"))
        for table, column in c.execute(text("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public' AND (is_identity = 'YES' OR column_default LIKE 'nextval%')")).all() if ready else []:
            c.execute(text(f"SELECT setval(pg_get_serial_sequence('public.{table}', '{column}'), COALESCE(MAX({column}), 0) + 1, false) FROM public.{table}"))
    if not ready:
        _first_setup()
        with engine().begin() as c:
            c.execute(text("CREATE SCHEMA fresh"))
            for name in tables:
                c.execute(text(f"CREATE TABLE fresh.{name} AS SELECT * FROM public.{name}"))
    yield
    providers.override = None


def _first_setup() -> None:
    with session_factory()() as db:
        seed(db)
        other = "ws-other"
        db.add(Workspace(id=other, name="Other", is_lab=True))
        db.flush()
        user = User(id=new_id("usr"), email="outsider@aegis.local", name="Outsider", password_hash=hasher.hash("test-password-1"))
        db.add_all([user, Asset(id="asset-other", workspace_id=other, name="Other asset", asset_type="x", owner="x", fixture_ids=[], tags=[]),
                    Identity(id="acct-other", workspace_id=other, name="Other", permissions=[]),
                    Policy(id=new_id("pol"), workspace_id=other, version=1, active=True, settings=DEFAULT_POLICY, changed_by="t", created_at=utcnow())])
        db.flush()
        db.add(Membership(user_id=user.id, workspace_id=other, role="admin"))
        db.commit()


@pytest.fixture
def db():
    with session_factory()() as session:
        yield session


@pytest.fixture
def lab():
    return lab_app.state.store


class Api:
    """A signed-in browser: keeps its cookie and sends the CSRF header."""

    def __init__(self, role: str, password: str = "test-password-1"):
        self.http = TestClient(app)
        r = self.http.post("/api/v1/auth/login", json={"email": f"{role}@aegis.local", "password": password})
        assert r.status_code == 200, r.text
        self.http.headers["X-CSRF-Token"] = self.get("/me").json()["csrf_token"]

    def get(self, path, **kw):
        return self.http.get(f"/api/v1{path}", **kw)

    def post(self, path, body=None, expect: int | None = None):
        r = self.http.post(f"/api/v1{path}", json=body if body is not None else {})
        assert expect is None or r.status_code == expect, (r.status_code, r.text)
        return r

    def patch(self, path, body):
        return self.http.patch(f"/api/v1{path}", json=body)


@pytest.fixture
def as_role():
    return Api


def drain(limit: int = 30) -> None:
    while limit and run_once():
        limit -= 1


def start(api: Api, scenario: str, mode: str = "rule_only", **kw) -> dict:
    r = api.post("/lab/runs", {"scenario": scenario, "mode": mode, **kw})
    assert r.status_code == 202, r.text
    drain()
    run = api.get(f"/lab/runs/{r.json()['id']}").json()
    assert run["status"] == "completed", run
    return api.get(f"/incidents/{run['incident_id']}").json()


def approve_and_run(api: Api, action: dict) -> None:
    r = api.post(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": "Reviewed in test"})
    assert r.status_code == 200, r.text
    r = api.post(f"/actions/{action['id']}/execute")
    assert r.status_code == 202, r.text
    drain()
