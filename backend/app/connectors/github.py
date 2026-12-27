"""Read-only security check of a real GitHub repository. It has no code path that writes to GitHub."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ..audit.service import Actor, activity, record
from ..config import get_settings
from ..models import Asset
from ..telemetry.service import EventIn
from ..util import DomainError, digest, new_id, utcnow

REPO = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
LABELS = {
    "visibility": "Visibility", "branch_protected": "Default branch is protected", "secret_scanning": "Secret scanning",
    "push_protection": "Push protection", "dependabot": "Dependency alerts", "deploy_keys": "Deploy keys", "webhooks": "Webhooks",
    "admins": "People with admin access", "security_policy": "Security policy file",
}


def _default_client() -> httpx.Client:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "aegisai-monitor"}
    if token := get_settings().github_token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url="https://api.github.com", headers=headers, timeout=15, follow_redirects=False)


client_factory: Callable[[], httpx.Client] = _default_client


def read(repo: str) -> dict[str, Any]:
    """Current settings. None means GitHub did not let us see that setting, which is never treated as safe."""
    if not REPO.match(repo) or ".." in repo:
        raise DomainError(422, "bad_repo", "Write the repository as owner/name, for example octocat/hello-world.")

    def get(path: str) -> Any:
        try:
            r = http.get(f"/repos/{repo}{path}")
        except httpx.HTTPError as err:
            raise DomainError(503, "github_unavailable", "GitHub could not be reached.") from err
        if r.status_code == 200:
            return r.json()
        if r.status_code in (403, 429) and r.headers.get("x-ratelimit-remaining") == "0":
            raise DomainError(503, "github_limit", "GitHub's hourly request limit is used up. Add AEGIS_GITHUB_TOKEN to .env for a higher one.")
        if r.status_code >= 500:
            raise DomainError(503, "github_unavailable", "GitHub answered with an error. Trying again later.")
        return None

    with client_factory() as http:
        info = get("")
        if info is None:
            raise DomainError(404, "repo_not_found", "GitHub does not show that repository. If it is private, add AEGIS_GITHUB_TOKEN to .env.")
        branch = get(f"/branches/{info['default_branch']}")
        community = get("/community/profile")
        analysis = info.get("security_and_analysis") or {}
        admin = (info.get("permissions") or {}).get("admin", False)

        def status(name: str) -> str | None:
            return (analysis.get(name) or {}).get("status")

        def names(path: str, pick: Callable[[dict[str, Any]], str]) -> list[str] | None:
            rows = get(path) if admin else None
            return None if rows is None else sorted(pick(x) for x in rows)

        security = (community or {}).get("files", {}).get("security")
        return {
            "visibility": "private" if info["private"] else "public",
            "branch_protected": branch.get("protected") if branch else None,
            "secret_scanning": status("secret_scanning"), "push_protection": status("secret_scanning_push_protection"),
            "dependabot": status("dependabot_security_updates"),
            "deploy_keys": names("/keys?per_page=100", lambda k: f"{k['title']} ({'read only' if k['read_only'] else 'can write'})"),
            "webhooks": names("/hooks?per_page=100", lambda h: httpx.URL(h["config"].get("url", "")).host or "unknown"),
            "admins": names("/collaborators?permission=admin&per_page=100", lambda c: c["login"]),
            "security_policy": bool(security) if community else None,
        }


def assess(posture: dict[str, Any]) -> list[dict[str, str]]:
    """Plain advice about the current settings. It informs a person and opens nothing by itself."""
    out = []
    good = {"branch_protected": True, "secret_scanning": "enabled", "push_protection": "enabled", "dependabot": "enabled", "security_policy": True}
    for key in (k for k in LABELS if k in posture):  # the database does not keep the order
        value = posture[key]
        if isinstance(value, list):
            text = ", ".join(value) or "none"
        else:
            text = value if isinstance(value, str) else {True: "yes", False: "no"}.get(value, "not visible")
        state = "unknown" if value is None else "info" if key not in good else "good" if value == good[key] else "advice"
        if key == "deploy_keys" and any("can write" in v for v in value or []):
            state = "advice"
        out.append({"key": key, "label": LABELS[key], "value": text, "state": state})
    return out


def drift(approved: dict[str, Any], live: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"field": LABELS[k], "key": k, "approved": approved[k], "observed": live.get(k)} for k in approved
            if approved[k] is not None and live.get(k) is not None and approved[k] != live[k]]


def add_repo(db: Session, actor: Actor, repo: str) -> Asset:
    live = read(repo)
    asset = Asset(id=new_id("asset"), workspace_id=actor.workspace_id, name=repo, asset_type="code repository", owner=repo.split("/")[0],
                  environment="github", criticality="high", health="unknown", tags=["real"], fixture_ids=[], created_at=utcnow(),
                  description="A real GitHub repository. AegisAI only reads its settings.", last_seen=utcnow(),
                  posture={"live": live, "approved": None, "checked_at": utcnow().isoformat(), "error": ""})
    db.add(asset)
    db.flush()
    record(db, actor, "repo.added", "asset", asset.id, details={"repo": repo})
    activity(db, actor.workspace_id, "repo", f"{repo} is being watched")
    return asset


def approve(db: Session, actor: Actor, asset: Asset, reason: str) -> None:
    asset.posture = {**asset.posture, "approved": asset.posture["live"]}
    asset.health = "healthy"
    record(db, actor, "repo.approved", "asset", asset.id, reason=reason, details={"settings": asset.posture["live"]})


def check(db: Session, asset: Asset) -> list[EventIn]:
    """Read again. A change from the approved settings becomes one event per distinct new state."""
    try:
        live = read(asset.name)
    except DomainError as err:
        asset.posture = {**asset.posture, "error": err.message, "checked_at": utcnow().isoformat()}
        asset.health = "unknown"
        raise
    before = asset.posture.get("live")
    asset.posture = {**asset.posture, "live": live, "error": "", "checked_at": utcnow().isoformat()}
    asset.last_seen = utcnow()
    approved = asset.posture.get("approved")
    if not approved:
        return []
    changes = drift(approved, live)
    asset.health = "degraded" if changes else "healthy"
    if not changes or live == before:
        return []
    return [EventIn(source="github", source_event_id=f"{asset.id}:{digest(live)[:16]}:{int(utcnow().timestamp())}", source_type="observed_github",
                    timestamp=utcnow(), asset_id=asset.id, event_type="posture", action="settings_changed", outcome="mismatch",
                    fields={"resource": asset.name, "changes": changes})]
