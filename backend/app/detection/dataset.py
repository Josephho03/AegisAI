"""Seeded synthetic activity: ordinary days, awkward-but-benign days, and abnormal windows.

The benign outliers (forgotten passwords, a new laptop, month-end reading, approved bulk edits)
deliberately overlap with the abnormal classes, so the task is not trivially separable.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .features import window_features

DOCS = [f"doc-{i:02d}" for i in range(24)]
START = datetime(2026, 1, 5, tzinfo=UTC)


@dataclass
class Ev:
    timestamp: datetime
    identity: str
    event_type: str
    action: str
    outcome: str
    fields: dict = field(default_factory=dict)


@dataclass
class Window:
    group: int  # simulated day: the unit of splitting
    identity: str
    kind: str
    label: int
    events: list[Ev]
    prior: datetime | None

    def features(self) -> list[float]:
        return window_features(self.events, self.prior)


Maker = Callable[[random.Random, "Builder"], None]


class Builder:
    def __init__(self, rng: random.Random, identity: str, at: datetime):
        self.rng, self.identity, self.at, self.events = rng, identity, at, []  # type: ignore[var-annotated]

    def add(self, etype: str, action: str, outcome: str, **fields: object) -> None:
        self.at += timedelta(seconds=self.rng.uniform(2, 25))
        self.events.append(Ev(self.at, self.identity, etype, action, outcome, dict(fields)))

    def logins(self, failures: int, successes: int, unknown: float) -> None:
        for outcome in ["failure"] * failures + ["success"] * successes:
            device = "unrecognized-device" if self.rng.random() < unknown else "known-device"
            self.add("auth", "login", outcome, device=device)

    def files(self, action: str, count: int, spread: int, outcome: str = "success") -> None:
        pool = self.rng.sample(DOCS, min(spread, len(DOCS)))
        for _ in range(count):
            self.add("file_access", action, outcome, resource=self.rng.choice(pool))


def _ordinary(r: random.Random, b: Builder) -> None:
    b.logins(1 if r.random() < 0.12 else 0, 1 if r.random() < 0.7 else 0, 0.03)
    b.files("read", r.randint(1, 6), 4)
    b.files("write", r.choice([0, 0, 0, 1, 2]), 2)


def _forgot_password(r: random.Random, b: Builder) -> None:
    b.logins(r.randint(3, 9), 1, 0.1)
    b.files("read", r.randint(0, 3), 2)


def _new_laptop(r: random.Random, b: Builder) -> None:
    b.logins(r.randint(0, 2), r.randint(1, 2), 1.0)
    b.files("read", r.randint(1, 5), 4)


def _month_end(r: random.Random, b: Builder) -> None:
    b.logins(0, 1, 0.02)
    b.files("read", r.randint(12, 24), 14)
    b.files("read", r.choice([0, 0, 1, 2]), 2, "denied")


def _approved_bulk_edit(r: random.Random, b: Builder) -> None:
    b.logins(0, 1, 0.02)
    b.files("write", r.randint(5, 11), 8)


def _burst(r: random.Random, b: Builder) -> None:
    b.logins(r.randint(8, 18), r.randint(1, 2), 0.95)
    b.files("read", r.randint(0, 6), 5)


def _low_and_slow(r: random.Random, b: Builder) -> None:
    b.logins(r.randint(3, 7), 1, 0.9)
    b.files("read", r.randint(2, 9), 7)


def _harvest(r: random.Random, b: Builder) -> None:
    b.logins(0, 1, 0.5)
    b.files("read", r.randint(12, 26), 18)
    b.files("read", r.randint(1, 6), 6, "denied")


def _tamper(r: random.Random, b: Builder) -> None:
    b.logins(r.randint(0, 2), 1, 0.6)
    b.files("write", r.randint(3, 10), 8)
    b.files("read", r.randint(0, 5), 4)


BENIGN: list[tuple[str, float, Maker]] = [
    ("ordinary", 0.88, _ordinary), ("forgot_password", 0.04, _forgot_password),
    ("new_laptop", 0.03, _new_laptop), ("month_end", 0.03, _month_end),
    ("approved_bulk_edit", 0.02, _approved_bulk_edit),
]
ABNORMAL: list[tuple[str, Maker]] = [
    ("credential_burst", _burst), ("low_and_slow", _low_and_slow),
    ("document_harvest", _harvest), ("document_tamper", _tamper),
]


def generate(seed: int, days: int, identities: int = 12, per_day: int = 7, abnormal_rate: float = 0.05,
             start: datetime = START) -> list[Window]:
    rng = random.Random(seed)
    windows: list[Window] = []
    last: dict[str, datetime] = {}
    for day in range(days):
        for person in range(identities):
            identity = f"person-{person:02d}"
            minutes = sorted(rng.sample(range(8 * 60, 19 * 60, 15), per_day))
            for minute in minutes:
                at = start + timedelta(days=day, minutes=minute, seconds=rng.uniform(0, 59))
                builder = Builder(rng, identity, at)
                if rng.random() < abnormal_rate:
                    kind, maker = rng.choice(ABNORMAL)
                    label = 1
                else:
                    kind, _, maker = rng.choices(BENIGN, [w for _, w, _ in BENIGN])[0]
                    label = 0
                maker(rng, builder)
                limit = builder.events[0].timestamp + timedelta(minutes=10) if builder.events else at
                events = [e for e in builder.events if e.timestamp < limit]
                if events:
                    windows.append(Window(day, identity, kind, label, events, last.get(identity)))
                    last[identity] = events[-1].timestamp
    return windows
