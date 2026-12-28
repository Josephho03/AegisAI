"""Lab service: a tiny mock portal plus three narrow, separately-keyed control surfaces.

read token     -> observe state, act as a test user (used by the API and the verifier)
execute token  -> the typed response actions (held only by the worker)
scenario token -> run or reset predefined scenarios (held only by the worker)
"""

from __future__ import annotations

import hmac
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from . import scenarios
from .store import APPROVED_ACL, FIXTURES, LabError, LabStore


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


Ident = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")]


class LoginBody(Strict):
    account_id: Ident


class ActionBody(Strict):
    action: Literal[
        "LAB_SUSPEND_TEST_ACCOUNT", "LAB_REVOKE_TEST_SESSIONS", "LAB_RESTORE_APPROVED_CONFIG",
        "LAB_RESTRICT_SAMPLE_FILE_ACCESS", "LAB_RESTORE_SAMPLE_FILE", "LAB_RESTORE_APPROVED_PAGE",
    ]
    target: Ident
    account_id: Ident | None = None
    baseline_id: Ident | None = None
    expected_state_hash: str
    idempotency_key: Annotated[str, Field(min_length=8, max_length=128)]


class RollbackBody(Strict):
    snapshot_id: Ident
    idempotency_key: Annotated[str, Field(min_length=8, max_length=128)]


class TriggerBody(Strict):
    scenario: str
    run_id: Ident
    seed: int = 1
    inject_verification_failure: bool = False
    steps: Annotated[list[dict[str, str | int]], Field(max_length=scenarios.MAX_STEPS)] | None = None
    paced: bool = False


RESTORES = {"LAB_RESTORE_APPROVED_CONFIG": "config", "LAB_RESTORE_SAMPLE_FILE": "document", "LAB_RESTORE_APPROVED_PAGE": "page"}


def resource_for(action: str, target: str) -> str:
    prefix = {
        "LAB_SUSPEND_TEST_ACCOUNT": "account", "LAB_REVOKE_TEST_SESSIONS": "sessions",
        "LAB_RESTRICT_SAMPLE_FILE_ACCESS": "acl", **dict.fromkeys(RESTORES, "file"),
    }[action]
    return f"{prefix}:{target}"


def create_app(data_dir: str, tokens: dict[str, str], approved_dir: str | None = None) -> FastAPI:
    store = LabStore(data_dir, approved_dir or Path(__file__).parent.parent / "fixtures" / "approved")
    app = FastAPI(title="AegisAI defensive lab", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store

    @app.exception_handler(LabError)
    async def lab_error(_: Request, err: LabError) -> JSONResponse:
        return JSONResponse({"code": err.code, "message": err.message}, status_code=err.status)

    def needs(*scopes: str) -> Callable[..., None]:
        def check(x_lab_token: Annotated[str, Header()] = "") -> None:
            if not any(tokens.get(s) and hmac.compare_digest(tokens[s], x_lab_token) for s in scopes):
                raise LabError(401, "bad_lab_token", "This caller does not hold that lab capability")
        return check

    read, execute, scenario = Depends(needs("read")), Depends(needs("execute")), Depends(needs("scenario"))

    def once(key: str, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        """Replay the stored result for a repeated idempotency key instead of acting twice."""
        with store.tx():
            row = store.db.execute("SELECT body FROM results WHERE idem_key=?", (key,)).fetchone()
            if row:
                return {**json.loads(row["body"]), "replayed": True}
            result = fn()
            store.db.execute("INSERT INTO results VALUES (?,?)", (key, json.dumps(result)))
            return {**result, "replayed": False}

    # ---- the mock application ------------------------------------------------------
    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/portal/health")
    def portal_health() -> JSONResponse:
        """The app loads its real config file here, so a broken file is a broken app."""
        with store.lock:
            errors = store.config_errors(store.read_live("cfg-portal"))
        return JSONResponse(
            {"status": "unhealthy" if errors else "healthy", "errors": errors}, 503 if errors else 200
        )

    @app.get("/portal/checkout")
    def checkout() -> dict:
        """The payment page exactly as a customer's browser would get it."""
        with store.lock:
            return {"html": store.read_live("web-checkout").decode("utf-8", "replace")}

    @app.post("/portal/login", dependencies=[read])
    def login(body: LoginBody) -> dict:
        with store.tx():
            return {"session": store.login(body.account_id, True, origin="verifier")}

    @app.get("/portal/documents/{doc_id}")
    def document(doc_id: str, authorization: Annotated[str, Header()] = "") -> dict:
        with store.lock:
            store.authorize_document(authorization.removeprefix("Bearer "), doc_id)
            return {"doc_id": doc_id, "content": store.read_live(doc_id).decode()}

    @app.post("/portal/logout")
    def logout(authorization: Annotated[str, Header()] = "") -> dict:
        with store.tx():
            store.logout(authorization.removeprefix("Bearer "))
        return {"ok": True}

    # ---- observation ---------------------------------------------------------------
    @app.get("/state", dependencies=[read])
    def state() -> dict:
        with store.lock:  # one consistent view: never half of a change in progress
            return {
                **store.full_state(),
                "accounts": store.accounts(),
                "acl": {d: store.acl(d) for d in APPROVED_ACL},
                "approved_acl": APPROVED_ACL,
                "files": {f: store.file_state(f) for f in FIXTURES},
            }

    @app.get("/state/{resource}", dependencies=[read])
    def resource(resource: str) -> dict:
        with store.lock:
            return store.resource_state(resource)

    # ---- typed response actions ------------------------------------------------------
    @app.post("/actions", dependencies=[execute])
    def act(body: ActionBody) -> dict:
        resource_id = resource_for(body.action, body.target)

        def run() -> dict[str, Any]:
            before = store.resource_state(resource_id)
            if before["state_hash"] != body.expected_state_hash:
                raise LabError(409, "stale_state", "Lab state changed since this action was reviewed")
            snapshot_id = store.snapshot(resource_id)
            if body.action == "LAB_SUSPEND_TEST_ACCOUNT":
                store.db.execute("UPDATE accounts SET status='suspended' WHERE id=?", (body.target,))
            elif body.action == "LAB_REVOKE_TEST_SESSIONS":
                store.db.execute("UPDATE sessions SET active=0 WHERE account_id=?", (body.target,))
            elif body.action == "LAB_RESTRICT_SAMPLE_FILE_ACCESS":
                store.account(body.account_id or "")
                store.db.execute(
                    "DELETE FROM acl WHERE doc_id=? AND account_id=?", (body.target, body.account_id)
                )
            else:
                meta = FIXTURES.get(body.target)
                if not meta or meta["kind"] != RESTORES[body.action] or meta["baseline_id"] != body.baseline_id:
                    raise LabError(422, "baseline_mismatch", "Fixture and approved baseline do not match")
                data = store.approved_bytes(body.target)
                fault = store.db.execute("DELETE FROM faults WHERE name='bad_restore' RETURNING name")
                if fault.fetchone():
                    # Harmless injected failure: the write "succeeds" but the content is wrong.
                    data = data.replace(b'"debug": false', b'"debug": true').replace(b"Status: ", b"State: ").replace(b"<button>", b"<button >")
                store.write_live(body.target, data)
            after = store.resource_state(resource_id)
            return {"resource": resource_id, "snapshot_id": snapshot_id,
                    "pre_state_hash": before["state_hash"], "post_state_hash": after["state_hash"]}

        return once(body.idempotency_key, run)

    @app.post("/rollback", dependencies=[execute])
    def rollback(body: RollbackBody) -> dict:
        def run() -> dict[str, Any]:
            resource_id = store.restore_snapshot(body.snapshot_id)
            return {"resource": resource_id, "post_state_hash": store.resource_state(resource_id)["state_hash"]}
        return once(body.idempotency_key, run)

    # ---- scenarios -------------------------------------------------------------------
    @app.post("/scenarios/trigger", dependencies=[scenario])
    def trigger(body: TriggerBody) -> dict:
        if body.inject_verification_failure:
            with store.tx():
                store.db.execute("INSERT OR IGNORE INTO faults VALUES ('bad_restore')")
        return scenarios.trigger(store, body.scenario, body.run_id, body.seed, body.steps, body.paced)

    @app.post("/scenarios/reset", dependencies=[scenario])
    def reset() -> dict:
        with store.lock:
            store.reset()
            return {"state_hash": store.full_state()["state_hash"]}

    return app


def app_from_env() -> FastAPI:
    return create_app(
        os.environ.get("LAB_DATA_DIR", "/data"),
        {s: os.environ[f"LAB_{s.upper()}_TOKEN"] for s in ("read", "execute", "scenario")},
    )
