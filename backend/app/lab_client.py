"""HTTP client for the lab. Each capability needs its own token, so a process can only do
what it was configured for: the API holds `read`; the worker also holds `execute`/`scenario`."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx

from .config import get_settings
from .util import DomainError


def _default_client() -> httpx.Client:
    return httpx.Client(base_url=get_settings().lab_url, timeout=10)


client_factory: Callable[[], Any] = _default_client


class LabClient:
    def __init__(self) -> None:
        self._http = client_factory()

    def _call(self, method: str, path: str, scope: str | None = None, session: str | None = None,
              json: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {}
        if scope:
            token = getattr(get_settings(), f"lab_{scope}_token")
            if not token:
                raise DomainError(403, "capability_missing", f"This process does not hold the lab '{scope}' capability")
            headers["X-Lab-Token"] = token
        if session:
            headers["Authorization"] = f"Bearer {session}"
        try:
            response = self._http.request(method, path, headers=headers, json=json)
        except httpx.HTTPError as err:
            raise DomainError(503, "lab_unavailable", "The lab service did not respond.") from err
        try:
            body = response.json()
        except ValueError as err:
            raise DomainError(503, "lab_unavailable", "The lab service returned an invalid reply.") from err
        if response.status_code >= 400 and "code" in body:
            raise DomainError(response.status_code, body["code"], body["message"])
        if response.status_code == 422:
            raise DomainError(422, "lab_rejected", "The lab rejected the request parameters.")
        return body

    # observation
    def state(self) -> dict[str, Any]:
        return self._call("GET", "/state", "read")

    def resource(self, resource: str) -> dict[str, Any]:
        return self._call("GET", f"/state/{resource}", "read")

    def portal_health(self) -> dict[str, Any]:
        return self._call("GET", "/portal/health")

    def checkout_page(self) -> str:
        return self._call("GET", "/portal/checkout")["html"]

    def login(self, account_id: str) -> str:
        return self._call("POST", "/portal/login", "read", json={"account_id": account_id})["session"]

    def read_document(self, session: str, doc_id: str) -> dict[str, Any]:
        return self._call("GET", f"/portal/documents/{doc_id}", session=session)

    def logout(self, session: str) -> None:
        self._call("POST", "/portal/logout", session=session)

    # mutation (worker only)
    def act(self, action: str, target: str, params: dict[str, Any], state_hash: str, key: str) -> dict[str, Any]:
        return self._call("POST", "/actions", "execute", json={
            "action": action, "target": target, **params, "expected_state_hash": state_hash,
            "idempotency_key": key})

    def rollback(self, snapshot_id: str, key: str) -> dict[str, Any]:
        return self._call("POST", "/rollback", "execute",
                          json={"snapshot_id": snapshot_id, "idempotency_key": key})

    def trigger(self, scenario: str, run_id: str, seed: int, inject_failure: bool, steps: list[dict[str, Any]] | None = None,
                paced: bool = False) -> dict[str, Any]:
        return self._call("POST", "/scenarios/trigger", "scenario", json={
            "scenario": scenario, "run_id": run_id, "seed": seed, "steps": steps, "paced": paced,
            "inject_verification_failure": inject_failure})

    def reset(self) -> dict[str, Any]:
        return self._call("POST", "/scenarios/reset", "scenario")
