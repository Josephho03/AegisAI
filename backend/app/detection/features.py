"""Per-identity activity windows. Training and live scoring share this exact code."""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Protocol

FEATURE_VERSION = "2"
WINDOW = timedelta(minutes=10)
FEATURES = (
    "login_failures", "login_successes", "failure_ratio", "reads", "writes", "denied",
    "distinct_resources", "unknown_device_ratio", "log_minutes_since_prior",
)
LABELS = {
    "login_failures": "failed sign-ins", "login_successes": "successful sign-ins",
    "failure_ratio": "share of sign-ins that failed", "reads": "document reads", "writes": "document writes",
    "denied": "denied requests", "distinct_resources": "distinct documents touched",
    "unknown_device_ratio": "share of sign-ins from unrecognized devices",
    "log_minutes_since_prior": "time since this identity was last active",
}


class EventLike(Protocol):
    timestamp: datetime
    event_type: str
    action: str
    outcome: str
    fields: dict


def window_features(events: Sequence[EventLike], prior: datetime | None) -> list[float]:
    """`prior` is the last activity before the window; nothing after the window is consulted."""
    auth = [e for e in events if e.event_type == "auth"]
    files = [e for e in events if e.event_type == "file_access"]
    failures = sum(e.outcome == "failure" for e in auth)
    successes = sum(e.outcome == "success" for e in auth)
    unknown = sum(e.fields.get("device") == "unrecognized-device" for e in auth)
    gap = (min(e.timestamp for e in events) - prior).total_seconds() / 60 if prior and events else 1440.0
    return [
        float(failures), float(successes), failures / len(auth) if auth else 0.0,
        float(sum(e.action == "read" and e.outcome == "success" for e in files)),
        float(sum(e.action == "write" and e.outcome == "success" for e in files)),
        float(sum(e.outcome == "denied" for e in files)),
        float(len({e.fields.get("resource") for e in files})),
        unknown / len(auth) if auth else 0.0,
        math.log1p(min(max(gap, 0.0), 10_080.0)),
    ]


def auth_rule(features: Sequence[float]) -> bool:
    """R-AUTH-01: many failures, then a success, inside one window, mostly from devices nobody recognizes.
    Without the last part, everyone who forgets their password on their own laptop would open an incident."""
    return features[0] >= 8 and features[1] >= 1 and features[7] >= 0.5


def denied_rule(features: Sequence[float]) -> bool:
    """R-ACCESS-01: repeated denied document requests inside one window."""
    return features[5] >= 4


def rule_flag(features: Sequence[float]) -> bool:
    return auth_rule(features) or denied_rule(features)


def split_windows(events: Iterable[EventLike]) -> list[list[EventLike]]:
    """Greedy, non-overlapping 10-minute windows over one identity's ordered events."""
    windows: list[list[EventLike]] = []
    for event in events:
        if windows and event.timestamp - windows[-1][0].timestamp < WINDOW:
            windows[-1].append(event)
        else:
            windows.append([event])
    return windows
