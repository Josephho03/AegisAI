"""The search language of the Hunt page and of a team's own rules.

    type:auth outcome:failure ip:203.0.113.* -account:root "late night"

Each term narrows the result. A field must be one of FIELDS, so a query can only ever become a bound
SQL parameter: there is no way to write SQL, a regular expression or a path to other data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sqlalchemy import String, and_, cast, or_, select, true
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from ..models import Asset, Event, Identity
from ..util import DomainError

MAX_LENGTH = 400
MAX_TERMS = 12
_TERM = re.compile(r'(?P<no>-)?(?:(?P<field>[a-z_]{1,20}):)?(?:"(?P<quoted>[^"]*)"|(?P<plain>\S+))')
FIELDS: dict[str, str] = {
    "type": "kind of event: auth, file_access, integrity, acl_change, account_change, network, artifact, posture or inventory",
    "action": "what was done: login, mfa_prompt, read, write, upload, create, modified, deleted, account_added",
    "outcome": "success, failure, denied, match or mismatch",
    "asset": "name or id of the system", "account": "account name or id", "ip": "source address, * at the end is allowed", "session": "one signed-in session",
    "path": "file path, document or upload address", "source": "lab, sensor or repository check that reported it", "device": "known-device or unrecognized-device",
    "service": "ssh, console, remote desktop", "run": "id of a lab run"}
# Every kind of event that is recorded, with its actions and their possible outcomes. Drafts written by a model are held to this.
_ANYWHERE: dict[str, dict[str, set[str]]] = {"auth": {"login": {"success", "failure"}}}
LAB_EVENTS = _ANYWHERE | {
    "file_access": {"read": {"success", "denied"}, "write": {"success"}}, "integrity": {"check": {"match", "mismatch"}},
    "acl_change": {"grant": {"success"}}, "artifact": {"submit": {"success"}}, "account_change": {"create": {"success"}}, "network": {"upload": {"success"}}}
LAB_EVENTS["auth"] = {**LAB_EVENTS["auth"], "mfa_prompt": {"success", "denied"}}
LIVE_EVENTS = _ANYWHERE | {
    "integrity": {"modified": {"mismatch"}, "deleted": {"mismatch"}, "restored": {"match"}, "created": {"success"}},
    "inventory": {f"{k}_{what}": {"mismatch"} for k in ("account", "port", "startup") for what in ("added", "changed")},
    "posture": {"settings_changed": {"mismatch"}}}
_JSON = {"ip": "source_ip", "device": "device", "service": "service", "session": "session"}
_COLUMN: dict[str, Any] = {"type": Event.event_type, "action": Event.action, "outcome": Event.outcome, "run": Event.lab_run_id}


@dataclass(frozen=True)
class Term:
    field: str  # "" searches everywhere
    value: str
    negate: bool


def parse(text: str) -> list[Term]:
    if len(text) > MAX_LENGTH:
        raise DomainError(422, "bad_query", f"Keep the search under {MAX_LENGTH} characters.")
    terms: list[Term] = []
    for hit in _TERM.finditer(text.strip()):
        field = hit["field"] or ""
        value = hit["quoted"] if hit["quoted"] is not None else hit["plain"]
        if field and field not in FIELDS:
            raise DomainError(422, "bad_query", f"'{field}:' is not a field. Use one of: {', '.join(FIELDS)}.")
        if not field and hit["plain"] and re.fullmatch(r"[a-z_]{1,20}:", value):  # "type:" with nothing after it
            field, value = value[:-1], ""
        if value.strip("* ") == "" and value != "*":
            raise DomainError(422, "bad_query", f"Write a value after '{field}:'." if field else "Write something to search for.")
        terms.append(Term(field, value, bool(hit["no"])))
    if len(terms) > MAX_TERMS:
        raise DomainError(422, "bad_query", f"Use at most {MAX_TERMS} terms.")
    return terms


def _like(column: Any, value: str, anywhere: bool = False) -> ColumnElement[bool]:
    """Exact unless the person asked for more. Only their * is a wildcard; %, _ and \\ are ordinary characters."""
    text = re.sub(r"([%_\\])", r"\\\1", value.lower())
    pattern = f"%{text}%" if anywhere and "*" not in value else text.replace("*", "%")
    return cast(column, String).ilike(pattern, escape="\\")


def _condition(db: Session, workspace_id: str, term: Term) -> ColumnElement[bool]:
    f, v = term.field, term.value
    if f in _COLUMN:
        return _like(_COLUMN[f], v)
    if f in _JSON:
        return _like(Event.fields[_JSON[f]].astext, v)
    if f == "source":
        return or_(_like(Event.source, v, True), _like(Event.source_type, v, True))
    if f == "path":
        return or_(*[_like(Event.fields[k].astext, v, True) for k in ("path", "resource", "destination")])
    assets = select(Asset.id).where(Asset.workspace_id == workspace_id, or_(_like(Asset.id, v), _like(Asset.name, v, True)))
    people = select(Identity.id).where(Identity.workspace_id == workspace_id, or_(_like(Identity.id, v), _like(Identity.name, v, True)))
    if f == "asset":
        return Event.asset_id.in_(assets)
    account = or_(_like(Event.fields["account"].astext, v), Event.identity_id.in_(people))
    if f == "account":
        return account
    return or_(account, Event.asset_id.in_(assets), _like(Event.event_type, v, True), _like(Event.action, v, True),
               *[_like(Event.fields[k].astext, v, True) for k in ("source_ip", "path", "resource", "account", "artifact_text", "name", "destination")])


def compile_query(db: Session, workspace_id: str, text: str) -> ColumnElement[bool]:
    """A condition on Event. A missing JSON field is NULL, which must count as "does not match" when negated."""
    parts: list[ColumnElement[bool]] = [Event.workspace_id == workspace_id]
    for term in parse(text):
        hit = _condition(db, workspace_id, term)
        parts.append(hit.is_not(true()) if term.negate else hit)
    return and_(*parts)


GROUPS = {"ip": "source address", "account": "account", "asset": "system", "none": "nothing, count everything together"}
