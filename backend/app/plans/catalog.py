"""The complete set of things AegisAI is able to do. Anything not listed here does not exist."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class NoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BaselineParams(NoParams):
    baseline_id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")


class AccountParams(NoParams):
    account_id: str = Field(pattern=r"^[a-z0-9-]{1,64}$")


@dataclass(frozen=True)
class ActionSpec:
    action_type: str
    title: str
    params: type[BaseModel]
    target_kind: str  # identity | config | document | page | host file
    resource_kind: str
    effect: str
    preconditions: tuple[str, ...]
    checks: tuple[str, ...]
    rollback: str

    def resource(self, target: str) -> str:
        return f"{self.resource_kind}:{target}"


CATALOG: dict[str, ActionSpec] = {
    s.action_type: s
    for s in (
        ActionSpec(
            "LAB_SUSPEND_TEST_ACCOUNT", "Suspend test account", NoParams, "identity", "account",
            "The lab portal refuses every sign-in and request from this account.",
            ("Account state is unchanged since the preview",),
            ("Sign-in as the target account is refused", "An unrelated account can still sign in"),
            "Restore the account status captured in the snapshot",
        ),
        ActionSpec(
            "LAB_REVOKE_TEST_SESSIONS", "Revoke test sessions", NoParams, "identity", "sessions",
            "Every active portal session for this account stops working.",
            ("The set of active sessions is unchanged since the preview",),
            ("The account has no active sessions", "An unrelated account can still sign in"),
            "Re-activate exactly the sessions captured in the snapshot",
        ),
        ActionSpec(
            "LAB_RESTORE_APPROVED_CONFIG", "Restore approved configuration", BaselineParams, "config", "file",
            "The live portal config is atomically replaced by the approved baseline.",
            ("File hash is unchanged since the preview", "Baseline is registered and approved"),
            ("File hash equals the approved hash", "Config passes schema validation", "Portal health check passes"),
            "Write back the exact file captured in the snapshot",
        ),
        ActionSpec(
            "LAB_RESTRICT_SAMPLE_FILE_ACCESS", "Remove document access", AccountParams, "document", "acl",
            "One account is removed from one document's access list.",
            ("Access list is unchanged since the preview",),
            ("The removed account is refused by the portal", "An approved account can still open the document"),
            "Restore the access list captured in the snapshot",
        ),
        ActionSpec(
            "LAB_RESTORE_SAMPLE_FILE", "Restore sample document", BaselineParams, "document", "file",
            "The altered document is atomically replaced by its approved copy.",
            ("File hash is unchanged since the preview", "Baseline is registered and approved"),
            ("File hash equals the approved hash", "An approved account can open the document"),
            "Write back the exact file captured in the snapshot",
        ),
        ActionSpec(
            "LAB_RESTORE_APPROVED_PAGE", "Restore approved page", BaselineParams, "page", "file",
            "The altered web page is atomically replaced by its approved copy.",
            ("File hash is unchanged since the preview", "Baseline is registered and approved"),
            ("File hash equals the approved hash", "The page a customer receives loads only approved scripts"),
            "Write back the exact file captured in the snapshot",
        ),
        ActionSpec(
            "HOST_RESTORE_FILE", "Restore approved file", BaselineParams, "host file", "hostfile",
            "The sensor on that computer replaces the file with its approved copy.",
            ("The file is unchanged since the preview", "The owner started the sensor with --allow-restore",
             "The computer holds the exact approved copy"),
            ("A fresh SHA-256 from disk equals the approved hash", "It is still equal a moment later"),
            "Put back the version saved on that computer just before the change",
        ),
    )
}
LAB_ACTIONS = tuple(sorted(a for a in CATALOG if a.startswith("LAB_")))
HOST_ACTIONS = tuple(sorted(a for a in CATALOG if a.startswith("HOST_")))

ROLLBACK_ACTION = "ROLLBACK_ACTION"


def actions_for(is_lab: bool) -> tuple[str, ...]:
    return LAB_ACTIONS if is_lab else HOST_ACTIONS


def describe(spec: ActionSpec) -> dict[str, Any]:
    return {
        "action_type": spec.action_type, "title": spec.title, "effect": spec.effect,
        "target_kind": spec.target_kind, "params": list(spec.params.model_fields),
        "preconditions": spec.preconditions, "checks": spec.checks, "rollback": spec.rollback,
    }
