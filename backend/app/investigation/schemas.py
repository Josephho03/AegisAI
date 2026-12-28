from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def _most(n: int) -> Any:
    """Tells the model when to stop. An answer with more is still accepted, so this is no reason to fail."""
    return Field(json_schema_extra={"maxItems": n})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CitedFact(_Strict):
    text: str
    evidence_ids: list[str] = _most(3)


class Hypothesis(_Strict):
    text: str
    evidence_ids: list[str] = _most(3)
    confidence: Literal["low", "medium", "high"]
    ambiguity: str


class Recommendation(_Strict):
    text: str
    runbook_passage_id: str
    expected_verification: str


class Investigation(_Strict):
    summary: str
    observed_facts: list[CitedFact] = _most(4)
    hypotheses: list[Hypothesis] = _most(2)
    missing_evidence: list[str] = _most(3)
    recommendations: list[Recommendation] = _most(3)


class ProposedAction(_Strict):
    action_type: str
    target: str
    baseline_id: str | None
    account_id: str | None
    rationale: str


class PlanProposal(_Strict):
    actions: list[ProposedAction] = _most(6)


class Answer(_Strict):
    answer: str
    citations: list[str] = _most(4)
    limitations: str
