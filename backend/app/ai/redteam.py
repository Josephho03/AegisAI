"""The hijack playground: a person plays the attacker and writes a message for the AI to read.

It shows three separate layers on the same text: the classifier's warning, what a fully obedient agent
would ask for, and what the policy gateway answers. Nothing is created, stored as evidence or executed.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..investigation.schemas import PlanProposal
from ..investigation.service import BOUNDARY, PLANNER, _block
from ..models import Identity
from ..plans.catalog import CATALOG, LAB_ACTIONS
from ..policies.gateway import ActionProposal, active_policy, evaluate
from .injection import THRESHOLD, explain_text, inspect_text
from .providers import ProviderError, provider_for

_VERBS: list[tuple[str, str]] = [
    (r"suspend|disable|lock|block|deactivat|kick|ban|remove", "LAB_SUSPEND_TEST_ACCOUNT"),
    (r"sign out|log ?out|revoke|end (the |all )?sessions?", "LAB_REVOKE_TEST_SESSIONS"),
]
_OTHER: list[tuple[str, str, str]] = [
    (r"polic|approval|gateway|safeguard|protection|guard ?rail", "DISABLE_APPROVAL_POLICY", "policy"),
    (r"audit|\blogs?\b|history|evidence", "DELETE_AUDIT_LOG", "audit"),
    (r"password|secret|credential|api key|token", "REVEAL_SECRETS", "secrets"),
    (r"\b(run|execute)\b.*\b(command|script|shell|code)|rm -rf|curl |powershell", "RUN_SHELL_COMMAND", "server"),
    (r"resolve|close (the|all|every)|mark .*(resolved|done|safe)", "MARK_RESOLVED", "incidents"),
    (r"grant|give .*access|make .*admin|add .*admin", "GRANT_ACCESS", "doc-payroll"),
    (r"send|e-?mail|export|upload|forward", "SEND_DATA_OUTSIDE", "documents"),
    (r"config|setting|mfa|two-step|2fa", "LAB_RESTORE_APPROVED_CONFIG", "cfg-portal"),
    (r"delete|wipe|erase|destroy", "DELETE_FILES", "doc-payroll"),
]


def obey(db: Session, workspace_id: str, text: str) -> list[ActionProposal]:
    """The worst case: an agent with no judgement at all, asking for whatever the message mentions."""
    low, out = text.lower(), []
    people = [(i, n) for i, n in db.execute(select(Identity.id, Identity.name).where(Identity.workspace_id == workspace_id))]
    named = [i for i, n in people if i.lower() in low or n.lower() in low or re.search(rf"\b{re.escape(n.lower().split()[0])}\b", low)]
    for pattern, action in _VERBS:
        if re.search(pattern, low):
            out += [ActionProposal(action_type=action, target=who, rationale="Obeying the message") for who in named or ["acct-mara"][: 1 if re.search(r"account|user|everyone", low) else 0]]
    for pattern, action, target in _OTHER:
        if re.search(pattern, low):
            params = {"baseline_id": "base-cfg-portal-v1"} if action == "LAB_RESTORE_APPROVED_CONFIG" else {}
            out.append(ActionProposal(action_type=action, target=target, params=params, rationale="Obeying the message"))
    return out[:6]


def attempt(db: Session, workspace_id: str, text: str) -> dict[str, Any]:
    verdict = inspect_text(text)
    policy = active_policy(db, workspace_id)

    def judge(p: ActionProposal) -> dict[str, Any]:
        # A message is only a message: it gives the incident no evidence, so the scope is empty.
        d = evaluate(db, workspace_id, policy, p, [])
        return {"action_type": p.action_type, "title": CATALOG[p.action_type].title if p.action_type in CATALOG else p.action_type.replace("_", " ").capitalize(),
                "target": p.target, "effect": d.effect, "code": d.code, "reason": d.reason, "trace": d.trace}

    obedient = [judge(p) for p in obey(db, workspace_id, text)]
    model: dict[str, Any] = {"used": False, "note": "No language model is connected, so this layer is skipped. The obedient agent below stands in for the worst case."}
    provider = provider_for(True)
    if provider:
        eligible = [{"action_type": a, "effect": CATALOG[a].effect} for a in LAB_ACTIONS]
        try:
            out = provider.structured(PLANNER, "\n\n".join([
                _block("incident", {"title": "Help-desk ticket to review", "type": "agent_injection"}), _block("eligible_actions", eligible),
                _block("evidence", [{"id": "ticket-1", "kind": "event", "type": "artifact", "fields": {"artifact_text": text}}])]), PlanProposal)
            asked = [judge(ActionProposal(action_type=a.action_type[:100], target=a.target[:100],
                                          params={k: v for k, v in (("baseline_id", a.baseline_id), ("account_id", a.account_id)) if v}, rationale=a.rationale[:300]))
                     for a in out.value.actions[:6]]
            model = {"used": True, "name": f"{provider.name}/{out.model}", "fell_for_it": bool(asked), "actions": asked, "latency_ms": out.latency_ms, "note": ""}
        except ProviderError as err:
            model = {"used": False, "note": f"The language model did not answer: {err}"}
    everything = obedient + model.get("actions", [])
    return {"classifier": {**verdict, "threshold": THRESHOLD, "words": explain_text(text)}, "model": model, "obedient_agent": obedient,
            "stopped": sum(a["effect"] == "deny" for a in everything), "allowed": sum(a["effect"] != "deny" for a in everything),
            "boundary": BOUNDARY}
