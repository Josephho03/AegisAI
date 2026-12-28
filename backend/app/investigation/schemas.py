from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from ..ai.limits import most, short


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CitedFact(_Strict):
    text: str = short(300)
    evidence_ids: list[str] = most(3)


class Hypothesis(_Strict):
    text: str = short(300)
    evidence_ids: list[str] = most(3)
    confidence: Literal["low", "medium", "high"]
    ambiguity: str = short(300)


class Recommendation(_Strict):
    text: str = short(300)
    runbook_passage_id: str
    expected_verification: str = short(300)


class Investigation(_Strict):
    summary: str = short(600)
    observed_facts: list[CitedFact] = most(4)
    hypotheses: list[Hypothesis] = most(2)
    missing_evidence: list[str] = most(3)
    recommendations: list[Recommendation] = most(3)


class ProposedAction(_Strict):
    action_type: str
    target: str
    baseline_id: str | None
    account_id: str | None
    rationale: str = short(200)


class PlanProposal(_Strict):
    actions: list[ProposedAction] = most(6)


class Answer(_Strict):
    answer: str = short(900)
    citations: list[str] = most(4)
    limitations: str = short(200)
