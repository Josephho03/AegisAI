"""Deterministic investigation used when no model is available. Labeled as such everywhere."""

from __future__ import annotations

from typing import Any

from ..models import Detection, Event, Incident
from ..util import plural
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
            facts.append(CitedFact(text=f"After signing in, the account was refused {plural(len(denied), 'time')} on a restricted document.",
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
    elif kind in ("login_attack", "host_account_compromise"):
        fails, wins = pick(event_type="auth", outcome="failure"), pick(event_type="auth", outcome="success")
        names = sorted({e.fields["account"] for e in fails})
        places = sorted({e.fields["source_ip"] for e in fails})
        facts.append(CitedFact(text=f"The saved evidence holds {len(fails)} failed sign-ins from {', '.join(places[:3])} on {plural(len(names), 'account name')}: {', '.join(names[:5])}.",
                               evidence_ids=[e.id for e in fails[:2] + fails[-1:]]))
        if wins:
            facts.append(CitedFact(text=f"{wins[0].fields['account']} was then signed in from {wins[0].fields['source_ip']} using {wins[0].fields['service']}.", evidence_ids=[wins[0].id]))
            hypotheses = [Hypothesis(text="Someone other than the owner guessed or already knew the password.", confidence="medium", evidence_ids=[wins[0].id, fails[-1].id],
                                     ambiguity="The owner mistyping a password several times looks the same. Ask them."),
                          Hypothesis(text="The owner forgot the password, then remembered it.", confidence="low", evidence_ids=[wins[0].id],
                                     ambiguity="More likely if the address is one they normally use.")]
            missing = ["Whether the account's owner recognizes this sign-in", "What was done after the sign-in: the sensor does not record commands"]
        else:
            hypotheses = [Hypothesis(text="An automated tool is guessing passwords.", confidence="high" if len(names) > 3 else "medium",
                                     evidence_ids=[e.id for e in fails[:2]], ambiguity="A program with an old saved password also fails repeatedly, usually with one account name.")]
            missing = ["Who controls the source address"]
    elif kind == "host_file_change":
        changed = {e.fields["resource"]: e for e in pick(event_type="integrity", outcome="mismatch")}
        for e in list(changed.values())[:8]:
            facts.append(CitedFact(text=f"{e.fields['path']} was {e.action} and no longer has its approved SHA-256.", evidence_ids=[e.id]))
        hypotheses = [Hypothesis(text="Someone or something changed the file without a review.", confidence="medium", evidence_ids=[e.id for e in changed.values()][:5],
                                 ambiguity="Your own edit or a software update looks exactly the same. If it was you, accept the new version.")]
        missing = ["Which program or person wrote the file: the sensor sees the result, not the author"]
    elif kind == "host_inventory_change":
        new = {e.fields["resource"]: e for e in pick(event_type="inventory", outcome="mismatch")}
        for e in list(new.values())[:8]:
            facts.append(CitedFact(text=f"{e.fields['label'].capitalize()} {'changed' if e.action == 'startup_changed' else 'is new'} since a person approved this computer.", evidence_ids=[e.id]))
        hypotheses = [Hypothesis(text="A program was installed or updated, or a setting was changed on purpose.", confidence="medium", evidence_ids=[e.id for e in new.values()][:5],
                                 ambiguity="Most new items are harmless. The question is whether you know this one."),
                      Hypothesis(text="An intruder left a way to come back.", confidence="low", evidence_ids=[e.id for e in new.values()][:5],
                                 ambiguity="More likely if the item appeared soon after a suspicious sign-in.")]
        missing = ["Which program or person made the change", "What the item does when it runs: the sensor sends its name and fingerprint, not its contents"]
    elif kind == "rule_match":
        hypotheses = [Hypothesis(text="This is what the rule or watchlist entry was written to find.", confidence="medium", evidence_ids=[d.id for d in detections][:3],
                                 ambiguity="A rule counts events. It cannot tell why they happened.")]
        missing = ["The reason for these events: open them in Hunt and look at what happened just before and after"]
    elif kind == "repo_exposure":
        for c in (c for e in events for c in e.fields.get("changes", [])):
            facts.append(CitedFact(text=f"{c['field']} is now {c['observed']!r}; the approved value is {c['approved']!r}.", evidence_ids=[e.id for e in events][:1]))
        hypotheses = [Hypothesis(text="Someone with admin access changed the settings.", confidence="high", evidence_ids=[e.id for e in events][:1],
                                 ambiguity="It may have been a planned change by you or a teammate.")]
        missing = ["Who changed it: open the repository's Settings, then the security log on GitHub"]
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
        for p in passages if p["section"] in ("Contain", "Repair", "Recover")]
    return Investigation(
        summary=f"{incident.title}. {incident.impact} Severity is {incident.severity}: {incident.severity_reason}",
        observed_facts=facts, hypotheses=hypotheses, missing_evidence=missing, recommendations=recommendations)
