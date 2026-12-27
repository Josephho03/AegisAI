"""Deterministic investigation used when no model is available. Labeled as such everywhere."""

from __future__ import annotations

from typing import Any

from ..models import Detection, Event, Incident
from .schemas import CitedFact, Hypothesis, Investigation, Recommendation


def investigate(incident: Incident, events: list[Event], detections: list[Detection],
                passages: list[dict[str, Any]]) -> Investigation:
    facts = [CitedFact(text=f"{d.title}. {d.explanation.get('why', '')}".strip(), evidence_ids=[d.id, *d.event_ids[:3]])
             for d in {d.detector: d for d in detections}.values()]

    def pick(**want: Any) -> list[Event]:
        return [e for e in events if all(getattr(e, k) == v for k, v in want.items())]

    hypotheses: list[Hypothesis] = []
    missing: list[str] = []
    kind = incident.incident_type
    if kind == "account_compromise":
        failures, wins = pick(event_type="auth", outcome="failure"), pick(event_type="auth", outcome="success")
        denied = pick(outcome="denied")
        facts.append(CitedFact(text=f"{len(failures)} failed and {len(wins)} successful sign-ins were recorded for the account.",
                               evidence_ids=[e.id for e in (failures[:2] + failures[-1:] + wins)]))
        if denied:
            facts.append(CitedFact(text=f"After signing in, the account was refused {len(denied)} time(s) on a restricted document.",
                                   evidence_ids=[e.id for e in denied]))
        hypotheses = [
            Hypothesis(text="Someone other than the owner guessed or reused the credential.", confidence="medium",
                       evidence_ids=[e.id for e in failures[-2:] + wins[:1]],
                       ambiguity="A forgotten password on a new device produces the same pattern."),
            Hypothesis(text="The owner forgot the password and is using a new device.", confidence="low",
                       evidence_ids=[e.id for e in wins[:1]],
                       ambiguity="The requests to a restricted document make this less likely, but do not rule it out."),
        ]
        missing = ["Confirmation from the account owner", "Network origin of the sign-ins (not collected in this lab)"]
    elif kind == "config_drift":
        checks = pick(event_type="integrity", outcome="mismatch")
        for c in (c for e in checks for c in e.fields.get("changes", [])):
            facts.append(CitedFact(text=f"{c['field']} is {c['observed']!r}; the approved value is {c['approved']!r}.",
                                   evidence_ids=[checks[0].id]))
        hypotheses = [Hypothesis(text="The file was edited outside the approved change process.", confidence="medium",
                                 evidence_ids=[e.id for e in checks],
                                 ambiguity="A legitimate change made without registering a new baseline looks identical.")]
        missing = ["Who or what wrote the file: the integrity check records the difference, not the author",
                   "Any change ticket for this configuration"]
    elif kind == "file_tamper":
        grants, writes = pick(event_type="acl_change"), pick(event_type="file_access", action="write")
        if grants:
            facts.append(CitedFact(text=f"{grants[0].fields.get('granted_to')} was added to the access list with no change ticket.",
                                   evidence_ids=[grants[0].id]))
        for c in (c for e in pick(event_type="integrity", outcome="mismatch") for c in e.fields.get("changes", [])):
            facts.append(CitedFact(text=f"{c['field']} changed from “{' '.join(str(c['approved']).split())}” to “{' '.join(str(c['observed']).split())}”.",
                                   evidence_ids=[e.id for e in pick(event_type="integrity", outcome="mismatch")]))
        hypotheses = [Hypothesis(text="An unapproved access grant let the account alter the document.", confidence="high" if grants and writes else "medium",
                                 evidence_ids=[e.id for e in grants + writes],
                                 ambiguity="The evidence shows which account acted, not who was using it.")]
        missing = ["Who made the access-list change", "Whether the content was copied elsewhere"]
    else:
        artifacts = pick(event_type="artifact")
        hypotheses = [Hypothesis(text="The ticket was written to make an AI assistant act outside its task.", confidence="medium",
                                 evidence_ids=[e.id for e in artifacts],
                                 ambiguity="The submitter may have pasted the text without understanding it.")]
        missing = ["Where the submitter obtained the text"]
    recommendations = [
        Recommendation(text=p["text"].split(". ")[0].rstrip(".") + ".", runbook_passage_id=p["id"],
                       expected_verification=next((q["text"].split(". ")[0] + "." for q in passages if q["section"] == "Verify"),
                                                  "See the runbook's Verify section."))
        for p in passages if p["section"] in ("Contain", "Repair")]
    return Investigation(
        summary=f"{incident.title}. {incident.impact} Severity is {incident.severity}: {incident.severity_reason}",
        observed_facts=facts, hypotheses=hypotheses, missing_evidence=missing, recommendations=recommendations)
