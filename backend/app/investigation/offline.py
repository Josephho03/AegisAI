"""Deterministic investigation used when no model is available. Labeled as such everywhere."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from ..models import Detection, Event, Incident
from ..util import plural
from .schemas import CitedFact, Hypothesis, Investigation, Recommendation

Parts = tuple[list[CitedFact], list[Hypothesis], list[str]]


def _fact(text: str, events: list[Event]) -> CitedFact:
    return CitedFact(text=text, evidence_ids=[e.id for e in events[:6]])


def _maybe(text: str, confidence: Literal["low", "medium", "high"], events: list[Event], ambiguity: str) -> Hypothesis:
    return Hypothesis(text=text, confidence=confidence, evidence_ids=[e.id for e in events[:5]], ambiguity=ambiguity)


def _opened(events: list[Event], after: str) -> list[CitedFact]:
    """What was read once the intruder was in. One plain sentence, only when there is something to say."""
    read = [e for e in events if e.event_type == "file_access" and e.outcome == "success" and e.fields.get("source_ip") == after]
    names = sorted({str(e.fields.get("resource")) for e in read})
    return [_fact(f"From that address the account then opened {', '.join(names)}.", read)] if names else []


def _spray(events: list[Event], _: list[Detection]) -> Parts:
    failed, won = [e for e in events if e.outcome == "failure"], [e for e in events if e.action == "login" and e.outcome == "success"]
    facts = [_fact(f"{len({e.identity_id for e in failed})} different accounts refused the password from {failed[0].fields.get('source_ip')}, about once each.", failed)] if failed else []
    return (facts + (_opened(events, str(won[0].fields.get("source_ip"))) if won else []),
            [_maybe("Someone tried one common password on everybody and found the person who uses it.", "high", failed[-2:] + won[:1],
                    "A shared computer with one address, such as a front desk, can also show failures from many people, but rarely in a row.")],
            ["Which password was tried: it is never logged", "Whether the same address tried other services"])


def _push(events: list[Event], _: list[Detection]) -> Parts:
    asked = [e for e in events if e.action == "mfa_prompt"]
    said_yes = [e for e in asked if e.outcome == "success"]
    facts = [_fact(f"The accepted prompt came from {said_yes[0].fields.get('source_ip')}, a device the account never used before.", said_yes)] if said_yes else []
    return (facts + (_opened(events, str(said_yes[0].fields.get("source_ip"))) if said_yes else []),
            [_maybe("The intruder already had the password and kept asking until the owner gave in.", "high", asked[:2] + said_yes,
                    "The owner may have signed in on a new device with a slow phone. Many refusals make that unlikely.")],
            ["Whether someone contacted the owner and asked them to accept", "Where the password leaked"])


def _session(events: list[Event], detections: list[Detection]) -> Parts:
    d = next((x for x in detections if x.detector == "R-SESS-01"), None)
    away = [e for e in events if d and e.fields.get("source_ip") == d.explanation.get("used_from")]
    facts = [_fact("No sign-in was recorded from the second address, so no password and no second step was asked for.", away)] if away else []
    return (facts + (_opened(events, str(away[0].fields.get("source_ip"))) if away else []),
            [_maybe("The session was copied from the owner's browser, for example by malware or a fake sign-in page.", "medium", away,
                    "A person who changes network while signed in looks the same. The unrecognized device makes that less likely.")],
            ["How the session was copied", "Whether the owner's computer is infected"])


def _account(events: list[Event], _: list[Detection]) -> Parts:
    made, used = [e for e in events if e.event_type == "account_change"], [e for e in events if e.action == "login" and e.outcome == "success"]
    facts = [_fact(f"The account was used to sign in from {used[0].fields.get('source_ip')} right after it was made.", used)] if used else []
    return (facts, [_maybe("An intruder made the account to be able to come back later.", "medium", made + used[:1],
                           "A colleague in a hurry may have skipped the ticket. Ask before you delete anything.")],
            ["Who asked for the account", "How the person who made it got the right to do so"])


def _ransom(events: list[Event], _: list[Detection]) -> Parts:
    wrote, bad = [e for e in events if e.action == "write"], [e for e in events if e.event_type == "integrity" and e.outcome == "mismatch"]
    refused = [e for e in events if e.outcome == "denied"]
    facts = [_fact(f"{', '.join(sorted({str(e.fields.get('resource')) for e in bad}))} no longer match their approved copies.", bad)]
    if wrote:
        facts.append(_fact(f"One account wrote {plural(len(wrote), 'file')} from {wrote[0].fields.get('source_ip')}.", wrote))
    if refused:
        facts.append(_fact(f"The same account was refused on {refused[0].fields.get('resource')}, so that file survived.", refused))
    return (facts, [_maybe("The account was taken over and used to scramble every file it could reach.", "high", wrote[:2] + bad[:2],
                           "A broken backup or conversion program can also ruin many files, but it would not sign in from an unknown device.")],
            ["How the account was taken over", "Whether the files were copied out before they were scrambled"])


def _theft(events: list[Event], _: list[Detection]) -> Parts:
    read, sent = [e for e in events if e.action == "read" and e.outcome == "success"], [e for e in events if e.event_type == "network"]
    facts = [_fact(f"Before the upload, the account opened {plural(len({e.fields.get('resource') for e in read}), 'different document')} {len(read)} times. Each read was allowed.", read)] if read else []
    return (facts, [_maybe("Someone with normal access collected documents and sent them out.", "medium", read[-2:] + sent[:2],
                           "It could be agreed work with a new partner whose address nobody added to the approved list."),
                    _maybe("The account was taken over by an outsider.", "low", sent[:1], "The device is the usual one, which makes this less likely.")],
            ["What exactly was in the upload: only its size is recorded", "Whether the person has a reason to send files there"])


def _skimmer(events: list[Event], _: list[Detection]) -> Parts:
    bad = [e for e in events if e.event_type == "integrity" and e.outcome == "mismatch"]
    return ([], [_maybe("Someone changed the page so that it copies what customers type.", "high", bad,
                        "A new analytics or chat tool also adds a script. A person must have approved it, and nobody did.")],
            ["How the page was changed", "How many customers paid while the script was there"])


_STORIES: dict[str, Callable[[list[Event], list[Detection]], Parts]] = {
    "password_spray": _spray, "mfa_fatigue": _push, "session_theft": _session, "rogue_account": _account, "ransomware": _ransom, "data_theft": _theft, "web_skimmer": _skimmer}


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
        missing = ["Confirmation from the account owner", "Who is behind the source address"]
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
    elif kind in _STORIES:
        more, hypotheses, missing = _STORIES[kind](events, detections)
        facts += more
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
