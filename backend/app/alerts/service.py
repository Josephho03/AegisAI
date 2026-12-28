"""Tells a chat channel or an on-call tool about a serious incident.

The address comes only from the server's own settings, so no user of the website can point it anywhere.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from ..audit.service import record, system_actor
from ..config import get_settings
from ..jobs.queue import enqueue
from ..models import Asset, Incident
from ..util import DomainError

LEVELS = ("low", "medium", "high", "critical")
LOCAL = ("localhost", "127.0.0.1", "host.docker.internal")


def _default_client() -> httpx.Client:
    return httpx.Client(timeout=8, follow_redirects=False)


client_factory: Callable[[], httpx.Client] = _default_client


def status() -> dict[str, Any]:
    """Safe to show: the host only. The rest of a webhook address works like a password."""
    cfg = get_settings()
    if not cfg.alert_webhook_url:
        return {"on": False, "detail": "Off. To connect a Discord or Slack channel, run: python scripts/connect_alerts.py"}
    url = urlsplit(cfg.alert_webhook_url)
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in LOCAL):
        return {"on": False, "detail": "Off. The webhook address must start with https://."}
    return {"on": True, "detail": f"Sends {cfg.alert_min_severity} and higher to {url.hostname}{'' if cfg.alert_lab else ', real systems only'}."}


def consider(db: Session, incident: Incident, lab: bool) -> None:
    cfg = get_settings()
    if not status()["on"] or (lab and not cfg.alert_lab) or LEVELS.index(incident.severity) < LEVELS.index(cfg.alert_min_severity):
        return
    # Once per incident and level: it speaks again only if the incident gets worse.
    enqueue(db, incident.workspace_id, "alert", {"incident_id": incident.id}, f"alert:{incident.id}:{incident.severity}")


def _body(host: str, text: str, detail: dict[str, Any]) -> dict[str, Any]:
    if f".{host}".endswith((".discord.com", ".discordapp.com")):
        return {"content": text[:1900], "allowed_mentions": {"parse": []}}
    if f".{host}".endswith(".slack.com"):
        return {"text": text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}
    return {"text": text, "incident": detail}


def send(db: Session, workspace_id: str, incident: Incident | None) -> None:
    cfg = get_settings()
    if not status()["on"] or (incident and incident.is_benchmark):
        return
    if incident:
        assets = [a.name for i in incident.asset_ids if (a := db.get(Asset, i))]
        ref, link = f"INC-{incident.number:04d}", f"{cfg.public_url.rstrip('/')}/incidents/{incident.id}"
        text = f"[{incident.severity.upper()}] {ref} {incident.title}\n{incident.impact}\nOpen it: {link}"
        detail = {"ref": ref, "title": incident.title, "severity": incident.severity, "type": incident.incident_type, "systems": assets, "url": link}
    else:
        text, detail = "AegisAI test message. Alerts will arrive here.", {"ref": "TEST"}
    try:
        with client_factory() as http:
            answer = http.post(cfg.alert_webhook_url, json=_body(urlsplit(cfg.alert_webhook_url).hostname or "", text, detail))
        problem = "" if answer.is_success else "The webhook address is wrong or was deleted." if answer.status_code in (401, 403, 404) else f"The webhook answered {answer.status_code}."
    except httpx.HTTPError:
        problem = "The webhook could not be reached."
    record(db, system_actor("alerts", workspace_id), "alert.sent", "incident" if incident else "workspace", incident.id if incident else workspace_id,
           "failure" if problem else "success", problem)
    db.commit()
    if problem:
        raise DomainError(503, "alert_failed", problem)
