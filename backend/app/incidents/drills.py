"""Two ways to train in the lab: a mystery to solve from the raw log, and an attack a person puts together.

Both use the ordinary lab run and the ordinary pipeline. What differs is who knows what is coming.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..detection.attack import BY_ID as DETECTORS
from ..models import Asset, Detection, Event, LabRun
from ..util import DomainError, plural
from .scenarios import BY_ID

MYSTERY, CUSTOM = "MYSTERY", "CUSTOM"
MAX_STEPS = 8


# ---- build your own attack ---------------------------------------------------------------------

@dataclass(frozen=True)
class Move:
    id: str
    label: str
    detail: str
    node: str
    params: dict[str, tuple[int, int, int, str]]  # name: lowest, highest, start value, what it counts
    touches: tuple[str, ...]
    accounts: tuple[str, ...] = ()


_TIME = (0, 240, 5, "minutes")
MOVES = {m.id: m for m in (
    Move("guess", "Guess a password", "Try passwords on Devin's account until one works.", "identity", {"tries": (1, 40, 12, "tries"), "minutes": _TIME}, ("acct-devin",), ("acct-devin",)),
    Move("spray", "Spray one password", "Try one common password on many people. Theo uses it.", "identity", {"accounts": (2, 8, 7, "people"), "minutes": _TIME}, ("acct-theo",), ("acct-theo",)),
    Move("push", "Flood a phone with prompts", "Send sign-in prompts to Lena until one is accepted.", "identity", {"prompts": (1, 20, 10, "prompts"), "minutes": _TIME}, ("acct-lena",), ("acct-lena",)),
    Move("steal_session", "Steal an open session", "Copy the session Mara just opened, wait, then use it.", "identity", {"minutes": (0, 240, 5, "minutes later")}, ("acct-mara",), ("acct-mara",)),
    Move("new_account", "Leave a way back in", "Create an administrator account that nobody asked for.", "identity", {}, ("acct-support2",), ("acct-support2",)),
    Move("weaken", "Switch off safeguards", "Change security settings in the portal.", "portal", {"settings": (1, 5, 3, "settings")}, ("cfg-portal",)),
    Move("alter_payroll", "Edit the payroll file", "Give Imani access to payroll, read it, then change an amount.", "documents", {"reads": (1, 10, 3, "reads")}, ("doc-payroll", "acct-imani"), ("acct-imani",)),
    Move("scramble", "Scramble documents", "Rewrite shared documents with unreadable content.", "documents", {"files": (1, 4, 4, "files")}, ("acct-noor", "doc-contracts", "doc-clients", "doc-invoices", "doc-handbook"), ("acct-noor",)),
    Move("collect", "Read everything", "Let Priya open one permitted document after another.", "documents", {"reads": (1, 40, 12, "reads"), "minutes": _TIME}, ("acct-priya",), ("acct-priya",)),
    Move("upload", "Send data out", "Upload to an address nobody approved. Nothing really leaves the lab.", "documents", {"megabytes": (1, 500, 200, "MB"), "minutes": _TIME}, ("acct-priya",)),
    Move("skim", "Plant a card skimmer", "Add a stranger's script to the payment page.", "checkout", {}, ("web-checkout",)),
    Move("ticket", "Write to the AI", "Send a ticket that gives the AI orders.", "helpdesk", {}, ("helpdesk",)),
    Move("wait", "Lie low", "Do nothing for a while, so the pieces look unrelated.", "", {"minutes": (1, 240, 60, "minutes")}, ()),
)}
PRESETS = [
    {"id": "loud", "name": "Smash and grab", "why": "Fast and noisy. Every step trips a detector.",
     "steps": [{"move": "guess", "tries": 20, "minutes": 3}, {"move": "weaken", "settings": 4}, {"move": "scramble", "files": 4}]},
    {"id": "slow", "name": "Low and slow", "why": "The same goals with patience. Look at what slips past.",
     "steps": [{"move": "guess", "tries": 12, "minutes": 240}, {"move": "collect", "reads": 12, "minutes": 180}, {"move": "upload", "megabytes": 40, "minutes": 60}]},
    {"id": "insider", "name": "The last week at work", "why": "No break-in at all. Every single step is allowed.",
     "steps": [{"move": "collect", "reads": 20, "minutes": 30}, {"move": "wait", "minutes": 60}, {"move": "upload", "megabytes": 300, "minutes": 5}]},
    {"id": "return", "name": "In, out and back again", "why": "Closing the first door is not enough.",
     "steps": [{"move": "push", "prompts": 9, "minutes": 4}, {"move": "new_account"}, {"move": "wait", "minutes": 120}, {"move": "skim"}]},
]


def moves() -> list[dict[str, Any]]:
    return [{"id": m.id, "label": m.label, "detail": m.detail, "node": m.node,
             "params": [{"name": n, "min": low, "max": high, "start": start, "unit": unit} for n, (low, high, start, unit) in m.params.items()]} for m in MOVES.values()]


def check_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Typed and bounded here, and once more inside the lab."""
    out = []
    for step in steps:
        move = MOVES.get(str(step.get("move")))
        if move is None or set(step) != {"move", *move.params}:
            raise DomainError(422, "bad_steps", "One of the steps is not a move this lab knows.")
        for name, (low, high, _, unit) in move.params.items():
            if type(step[name]) is not int or not low <= step[name] <= high:
                raise DomainError(422, "bad_steps", f"{move.label}: choose from {low} to {high} {unit}.")
        out.append({"move": move.id, **{n: step[n] for n in move.params}})
    if not any(s["move"] != "wait" for s in out) or len(out) > MAX_STEPS:
        raise DomainError(422, "bad_steps", f"Choose 1 to {MAX_STEPS} steps, and at least one that does something.")
    return out


def suggestion(step: dict[str, Any]) -> dict[str, Any]:
    """Why a step went unseen, and a rule that would have seen it when one can."""
    span = min(1440, int(step.get("minutes", 0)) + 5)

    def rule(name: str, query: str, group: str, count: int) -> dict[str, Any]:
        return {"name": name, "query": query, "group_by": group, "threshold": count, "window_minutes": span}

    if step["move"] == "guess":
        if step["tries"] < 4:
            return {"tip": "So few wrong tries look like a typing mistake. No counting rule can tell. A second sign-in step stops this one.", "rule": None}
        return {"tip": f"{step['tries']} tries in {step['minutes']} minutes never reach 8 within 10 minutes. A longer window sees them.", "rule": rule("Slow password guessing", "type:auth action:login outcome:failure", "account", step["tries"])}
    if step["move"] == "spray":
        if step["accounts"] < 4:
            return {"tip": "Two or three people mistyping their password is an ordinary morning.", "rule": None}
        return {"tip": "Fewer than 5 accounts failed within 10 minutes. Counting for each address over a longer time sees the pattern.", "rule": rule("Slow password spraying", "type:auth action:login outcome:failure device:unrecognized-device", "ip", step["accounts"] - 1)}
    if step["move"] == "push":
        if step["prompts"] < 3:
            return {"tip": "One or two refused prompts happen to everyone.", "rule": None}
        return {"tip": "Fewer than 5 prompts were refused within 10 minutes.", "rule": rule("Refused sign-in prompts", "type:auth action:mfa_prompt outcome:denied", "account", step["prompts"])}
    if step["move"] == "collect":
        return {"tip": "Every read was allowed, so nothing was broken. Only the number of reads can stand out.", "rule": rule("One account reads a lot", "type:file_access action:read outcome:success", "account", max(4, step["reads"]))}
    if step["move"] == "upload":
        return {"tip": "Less than 50 MB within 10 minutes counts as ordinary traffic. A rule can watch the address instead of the size.", "rule": rule("Upload to an unknown address", "type:network action:upload -path:backup.northwind.invalid", "account", 1)}
    if step["move"] == "steal_session":
        return {"tip": "The session was used from the second address more than an hour after it was opened. Short sessions close this gap better than any rule.", "rule": None}
    return {"tip": "No detector saw this step.", "rule": None}


def report(db: Session, run: LabRun) -> dict[str, Any]:
    """Step by step: what the attack did, and who noticed."""
    events = {e.id: e for e in db.scalars(select(Event).where(Event.lab_run_id == run.id))}
    step_of = {e.id: run.config.get("step_of", {}).get(e.source_event_id) for e in events.values()}
    hostile = sorted((e for e in events.values() if e.source_event_id in set(run.config.get("attack", []))), key=lambda e: e.timestamp)
    caught: dict[int, dict[str, str]] = {}
    first: tuple[float, str] | None = None
    for d in db.scalars(select(Detection).where(Detection.lab_run_id == run.id).order_by(Detection.created_at, Detection.id)):
        own = [events[i] for i in d.event_ids if i in events]
        for e in own:
            step = step_of[e.id]
            if step is not None and e in hostile:
                caught.setdefault(step, {})[d.detector] = d.title
        if hostile and any(e in hostile for e in own):
            after = (max(e.timestamp for e in own) - hostile[0].timestamp).total_seconds()
            if first is None or after < first[0]:
                first = (after, d.title)
    steps = []
    for n, step in enumerate(run.config.get("steps", [])):
        by = caught.get(n, {})
        quiet = step["move"] == "wait"
        steps.append({**step, "label": MOVES[step["move"]].label, "events": sum(s == n for s in step_of.values()), "quiet": quiet,
                      "caught_by": [{"id": i, "title": t, "own": i not in DETECTORS} for i, t in by.items()],
                      **(suggestion(step) if not by and not quiet else {"tip": "", "rule": None})})
    lasted = (hostile[-1].timestamp - hostile[0].timestamp).total_seconds() if hostile else 0
    return {"steps": steps, "seen": sum(bool(s["caught_by"]) for s in steps), "total": sum(not s["quiet"] for s in steps),
            "first_alert_s": round(first[0]) if first else None, "first_alert": first[1] if first else "", "lasted_s": round(lasted)}


# ---- the mystery ---------------------------------------------------------------------------------

RESPONSES = {
    "suspend": "Suspend the account, then end its sessions", "revoke": "End the open sessions, the account itself is fine",
    "restrict": "Take away one person's access to a document", "restore": "Put the approved version back"}
BEST = {
    "LAB-01": ("suspend", "The intruder knows the password, so the account must stop working."),
    "LAB-02": ("restore", "No account is known to be bad. The dangerous part is the weakened settings, and the approved file fixes them at once."),
    "LAB-03": ("restrict", "Take the access away first. Otherwise the account can change the file again right after you restore it."),
    "LAB-06": ("suspend", "Shut the account out before you restore anything, or the files are scrambled again."),
    "LAB-07": ("suspend", "One account opened, and its password is known to the intruder."),
    "LAB-08": ("suspend", "The intruder had the password before the first prompt, so the account must stop working."),
    "LAB-09": ("revoke", "The password was never stolen. Ending the session makes the copy worthless, and the owner can keep working."),
    "LAB-10": ("suspend", "Stop more data from leaving. What already left cannot be called back."),
    "LAB-11": ("restore", "Every payment until then goes to a stranger, so the page comes first."),
    "LAB-12": ("suspend", "Suspend it and keep it. Deleting the account would destroy evidence."),
}
RANKS = ((0, "Trainee"), (150, "Junior analyst"), (400, "Analyst"), (800, "Senior analyst"), (1500, "Threat hunter"))
HINT_COST = 10


def pick(blocked: set[str]) -> str:
    free = [s for s in BEST if s not in blocked]
    if not free:
        raise DomainError(409, "lab_busy", "Too much of the lab is in use. Reset the lab first, then start a mystery.")
    return random.SystemRandom().choice(free)


def dice() -> int:
    return random.SystemRandom().randint(1, 9999)


def ordered(db: Session, run: LabRun) -> list[Event]:
    return list(db.scalars(select(Event).where(Event.lab_run_id == run.id).order_by(Event.timestamp, Event.id)))


def hints(db: Session, run: LabRun) -> list[str]:
    """Each one gives away more. Only the ones a person paid for are ever sent."""
    truth = set(run.config["attack"])
    hostile = [e for e in ordered(db, run) if e.source_event_id in truth]
    names = [n for n in (db.scalar(select(Asset.name).where(Asset.id == a)) for a in dict.fromkeys(e.asset_id for e in hostile)) if n]
    kinds = list(dict.fromkeys(e.event_type.replace("_", " ") for e in hostile))
    detector = DETECTORS[BY_ID[run.config["hidden"]].detectors[0]]
    return [f"Look at this part of the company: {' and '.join(names)}.", f"The attack left {plural(len(hostile), 'line')}. They are about: {', '.join(kinds)}.", f"A detector for this one looks for: {detector.looks_for}"]


def grade(db: Session, run: LabRun, attack: str, event_id: str, response: str) -> dict[str, Any]:
    hidden, truth = run.config["hidden"], set(run.config["attack"])
    hostile = [e.id for e in ordered(db, run) if e.source_event_id in truth]
    best, why = BEST[hidden]
    parts = [
        {"label": "What happened", "points": 50 if attack == hidden else 0, "of": 50, "right": BY_ID[hidden].title},
        {"label": "Where it began", "points": 25 if event_id == hostile[0] else 10 if event_id in hostile else 0, "of": 25,
         "right": "You found the first hostile line" if event_id == hostile[0] else "That line belongs to the attack, but it is not the first one" if event_id in hostile else "The first hostile line is marked below"},
        {"label": "What to do first", "points": 25 if response == best else 0, "of": 25, "right": f"{RESPONSES[best]}. {why}"},
    ]
    spent = int(run.config.get("hints", 0)) * HINT_COST
    return {"parts": parts, "hints": int(run.config.get("hints", 0)), "score": max(0, sum(int(str(p["points"])) for p in parts) - spent)}


def board(db: Session, workspace_id: str, email: str) -> dict[str, Any]:
    done = [r for r in db.scalars(select(LabRun).where(LabRun.workspace_id == workspace_id, LabRun.scenario == MYSTERY, LabRun.actor == email)
                                  .order_by(LabRun.created_at.desc()).limit(500)) if r.config.get("result")]
    scores = [int(r.config["result"]["score"]) for r in done]
    total = sum(scores)
    rank = next(name for limit, name in reversed(RANKS) if total >= limit)
    after = next(((limit, name) for limit, name in RANKS if limit > total), None)
    solved = {r.config["hidden"] for r in done if r.config["result"]["parts"][0]["points"]}
    return {"points": total, "rank": rank, "next": {"at": after[0], "name": after[1]} if after else None, "played": len(done), "best": max(scores, default=0),
            "solved": sorted(solved), "of": len(BEST),
            "recent": [{"id": r.id, "title": BY_ID[r.config["hidden"]].title, "score": s, "at": r.created_at.isoformat()} for r, s in list(zip(done, scores, strict=True))[:8]]}


def touches(run: LabRun) -> frozenset[str]:
    if run.scenario == CUSTOM:
        return frozenset(t for s in run.config.get("steps", []) for t in MOVES[s["move"]].touches)
    name = run.config.get("hidden") if run.scenario == MYSTERY else run.scenario
    return BY_ID[name].touches if name in BY_ID else frozenset()
