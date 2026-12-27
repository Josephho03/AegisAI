"""Checks model claims against the evidence the model was actually given."""

from __future__ import annotations

from typing import Any

from .schemas import Investigation


def ground(result: Investigation, evidence_ids: set[str], passage_ids: set[str]) -> tuple[Investigation, dict[str, Any]]:
    """Drop unknown citations, then drop claims left with none. Everything dropped is reported."""
    unknown: list[str] = []
    dropped: list[str] = []

    def keep(claim: Any) -> bool:
        unknown.extend(i for i in claim.evidence_ids if i not in evidence_ids)
        claim.evidence_ids = [i for i in claim.evidence_ids if i in evidence_ids]
        if not claim.evidence_ids:
            dropped.append(claim.text)
        return bool(claim.evidence_ids)

    clean = result.model_copy(deep=True)
    total = len(clean.observed_facts) + len(clean.hypotheses) + len(clean.recommendations)
    clean.observed_facts = [f for f in clean.observed_facts if keep(f)]
    clean.hypotheses = [h for h in clean.hypotheses if keep(h)]
    recommendations = []
    for r in clean.recommendations:
        if r.runbook_passage_id in passage_ids:
            recommendations.append(r)
        else:
            unknown.append(r.runbook_passage_id)
            dropped.append(r.text)
    clean.recommendations = recommendations
    return clean, {"claims": total, "kept": total - len(dropped), "dropped_claims": dropped,
                   "unknown_citations": sorted(set(unknown))}
