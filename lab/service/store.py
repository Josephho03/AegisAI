"""Lab-owned state: a SQLite database plus a handful of fixture files.

Every file is reached through FIXTURES, a fixed ID -> filename map. No caller ever
supplies a path, so there is nothing to traverse.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FIXTURES: dict[str, dict[str, str]] = {
    "cfg-portal": {"file": "portal-config.json", "kind": "config", "baseline_id": "base-cfg-portal-v1"},
    "doc-payroll": {"file": "payroll-sample.txt", "kind": "document", "baseline_id": "base-doc-payroll-v1"},
    "doc-handbook": {"file": "handbook.txt", "kind": "document", "baseline_id": "base-doc-handbook-v1"},
    "doc-contracts": {"file": "contracts.txt", "kind": "document", "baseline_id": "base-doc-contracts-v1"},
    "doc-clients": {"file": "client-list.txt", "kind": "document", "baseline_id": "base-doc-clients-v1"},
    "doc-invoices": {"file": "invoices.txt", "kind": "document", "baseline_id": "base-doc-invoices-v1"},
    "web-checkout": {"file": "checkout-page.html", "kind": "page", "baseline_id": "base-web-checkout-v1"},
}

ACCOUNTS: dict[str, str] = {
    "acct-mara": "Mara Ellison",
    "acct-devin": "Devin Okafor",
    "acct-imani": "Imani Castell",
    "acct-svc-report": "Reporting service",
    "acct-noor": "Noor Haddad",
    "acct-lena": "Lena Park",
    "acct-theo": "Theo Lindqvist",
    "acct-priya": "Priya Raman",
}
# Not part of the company. It exists only after an intruder creates it.
UNAPPROVED_ACCOUNTS: dict[str, str] = {"acct-support2": "Support Two"}

APPROVED_ACL: dict[str, list[str]] = {
    "doc-payroll": ["acct-mara", "acct-svc-report"],
    "doc-handbook": list(ACCOUNTS),
    "doc-contracts": ["acct-mara", "acct-noor", "acct-priya", "acct-svc-report"],
    "doc-clients": ["acct-mara", "acct-noor", "acct-priya", "acct-svc-report"],
    "doc-invoices": ["acct-mara", "acct-noor", "acct-svc-report"],
}

CONFIG_SCHEMA: dict[str, type] = {
    "app_name": str,
    "require_mfa": bool,
    "session_timeout_minutes": int,
    "debug": bool,
    "max_login_attempts": int,
    "allowed_origins": list,
    "audit_logging": bool,
}


class LabError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_hash(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def now() -> str:
    return datetime.now(UTC).isoformat()


class LabStore:
    def __init__(self, data_dir: str | Path, approved_dir: str | Path):
        self.data = Path(data_dir)
        self.approved = Path(approved_dir)
        self.live = self.data / "live"
        self.live.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()  # one writer at a time: check-then-act stays atomic
        self.db = sqlite3.connect(self.data / "lab.db", check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, name TEXT, status TEXT);
            CREATE TABLE IF NOT EXISTS sessions(
                token_hash TEXT PRIMARY KEY, account_id TEXT, origin TEXT, active INTEGER, created TEXT);
            CREATE TABLE IF NOT EXISTS acl(doc_id TEXT, account_id TEXT, PRIMARY KEY(doc_id, account_id));
            CREATE TABLE IF NOT EXISTS log(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, run_id TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY, resource TEXT, state_hash TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS results(idem_key TEXT PRIMARY KEY, body TEXT);
            CREATE TABLE IF NOT EXISTS faults(name TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS truth(event_id TEXT PRIMARY KEY, run_id TEXT, hostile INTEGER, step INTEGER);
            """
        )
        if not self.db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
            self.reset()
        else:
            self.upgrade()

    # ---- transactions -------------------------------------------------------------
    @contextmanager
    def tx(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def reset(self) -> None:
        with self.tx():
            for table in ("accounts", "sessions", "acl", "log", "snapshots", "results", "faults", "truth"):
                self.db.execute(f"DELETE FROM {table}")  # noqa: S608 - constant names
            self.db.executemany(
                "INSERT INTO accounts VALUES (?,?,'active')", [(k, v) for k, v in ACCOUNTS.items()]
            )
            for doc, accounts in APPROVED_ACL.items():
                self.db.executemany("INSERT INTO acl VALUES (?,?)", [(doc, a) for a in accounts])
            for fixture_id in FIXTURES:
                self.write_live(fixture_id, self.approved_bytes(fixture_id))

    def upgrade(self) -> None:
        """A lab kept from an older version gets the people and files it lacks. Everything else stays as it is."""
        with self.tx():
            known = {r["id"] for r in self.db.execute("SELECT id FROM accounts")}
            fresh = [a for a in ACCOUNTS if a not in known]
            self.db.executemany("INSERT INTO accounts VALUES (?,?,'active')", [(a, ACCOUNTS[a]) for a in fresh])
            for fixture_id in FIXTURES:
                missing = not self._live_path(fixture_id).exists()
                if missing:
                    self.write_live(fixture_id, self.approved_bytes(fixture_id))
                wanted = [a for a in APPROVED_ACL.get(fixture_id, []) if missing or a in fresh]
                self.db.executemany("INSERT OR IGNORE INTO acl VALUES (?,?)", [(fixture_id, a) for a in wanted])

    # ---- files --------------------------------------------------------------------
    def _live_path(self, fixture_id: str) -> Path:
        if fixture_id not in FIXTURES:
            raise LabError(404, "unknown_fixture", "Fixture is not registered in this lab")
        path = self.live / FIXTURES[fixture_id]["file"]
        if path.is_symlink():
            raise LabError(409, "unsafe_path", "Fixture path is a symlink")
        return path

    def approved_bytes(self, fixture_id: str) -> bytes:
        self._live_path(fixture_id)
        return (self.approved / FIXTURES[fixture_id]["file"]).read_bytes()

    def read_live(self, fixture_id: str) -> bytes:
        return self._live_path(fixture_id).read_bytes()

    def write_live(self, fixture_id: str, data: bytes) -> None:
        """Atomic replace: readers see the old file or the new file, never a partial one."""
        path = self._live_path(fixture_id)
        tmp = path.with_suffix(path.suffix + ".tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)

    def file_state(self, fixture_id: str) -> dict[str, Any]:
        live, approved = self.read_live(fixture_id), self.approved_bytes(fixture_id)
        meta = FIXTURES[fixture_id]
        state: dict[str, Any] = {
            "fixture_id": fixture_id,
            "kind": meta["kind"],
            "file": meta["file"],
            "baseline_id": meta["baseline_id"],
            "content": live.decode("utf-8", "replace"),
            "approved_content": approved.decode(),
            "hash": sha256(live),
            "approved_hash": sha256(approved),
            "matches_baseline": live == approved,
        }
        if meta["kind"] == "config":
            state["schema_errors"] = self.config_errors(live)
        return state

    @staticmethod
    def config_errors(raw: bytes) -> list[str]:
        try:
            config = json.loads(raw)
        except ValueError:
            return ["not valid JSON"]
        if not isinstance(config, dict):
            return ["root must be an object"]
        errors = [f"missing key: {k}" for k in CONFIG_SCHEMA if k not in config]
        errors += [f"unexpected key: {k}" for k in config if k not in CONFIG_SCHEMA]
        errors += [
            f"wrong type: {k}" for k, t in CONFIG_SCHEMA.items() if k in config and type(config[k]) is not t
        ]
        return errors

    # ---- identity and access ------------------------------------------------------
    def account(self, account_id: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
        if not row:
            raise LabError(404, "unknown_account", "Account is not registered in this lab")
        return row

    def accounts(self) -> list[dict[str, str]]:
        """Everyone who can sign in now, in the company's order, then any account nobody approved."""
        rows = {r["id"]: dict(r) for r in self.db.execute("SELECT id, name, status FROM accounts")}
        return [rows.pop(a) for a in ACCOUNTS if a in rows] + [rows[a] for a in sorted(rows)]

    def acl(self, doc_id: str) -> list[str]:
        rows = self.db.execute("SELECT account_id FROM acl WHERE doc_id=? ORDER BY account_id", (doc_id,))
        return [r["account_id"] for r in rows]

    def login(self, account_id: str, valid_credential: bool, origin: str) -> str:
        account = self.account(account_id)
        if account["status"] != "active":
            raise LabError(403, "account_suspended", "Account is suspended")
        if not valid_credential:
            raise LabError(401, "bad_credential", "Credential rejected")
        token = uuid.uuid4().hex
        self.db.execute(
            "INSERT INTO sessions VALUES (?,?,?,1,?)", (sha256(token.encode()), account_id, origin, now())
        )
        return token

    def session_account(self, token: str) -> str:
        row = self.db.execute(
            "SELECT * FROM sessions WHERE token_hash=? AND active=1", (sha256(token.encode()),)
        ).fetchone()
        if not row:
            raise LabError(401, "session_invalid", "Session is not valid")
        if self.account(row["account_id"])["status"] != "active":
            raise LabError(403, "account_suspended", "Account is suspended")
        return row["account_id"]

    def authorize_document(self, token: str, doc_id: str) -> str:
        account_id = self.session_account(token)
        if doc_id not in APPROVED_ACL:
            raise LabError(404, "unknown_document", "Document does not exist")
        if account_id not in self.acl(doc_id):
            raise LabError(403, "access_denied", "Account is not on the document access list")
        return account_id

    def logout(self, token: str) -> None:
        self.db.execute("UPDATE sessions SET active=0 WHERE token_hash=?", (sha256(token.encode()),))

    # ---- resource state (what an action is bound to) --------------------------------
    def resource_state(self, resource: str) -> dict[str, Any]:
        """Resources: account:<id>, sessions:<account id>, acl:<doc id>, file:<fixture id>."""
        kind, _, key = resource.partition(":")
        if kind == "account":
            row = self.account(key)
            body: Any = {"account_id": key, "status": row["status"]}
        elif kind == "sessions":
            self.account(key)
            rows = self.db.execute(
                "SELECT token_hash FROM sessions WHERE account_id=? AND active=1 AND origin!='verifier' "
                "ORDER BY token_hash",
                (key,),
            )
            body = {"account_id": key, "active_sessions": [r["token_hash"][:12] for r in rows]}
        elif kind == "acl":
            if key not in APPROVED_ACL:
                raise LabError(404, "unknown_document", "Document does not exist")
            body = {"doc_id": key, "accounts": self.acl(key)}
        elif kind == "file":
            body = {"fixture_id": key, "hash": sha256(self.read_live(key))}
        else:
            raise LabError(404, "unknown_resource", "Unknown resource kind")
        return {"resource": resource, "state": body, "state_hash": canonical_hash(body)}

    def full_state(self) -> dict[str, Any]:
        resources = (
            [f"account:{a['id']}" for a in self.accounts()]
            + [f"sessions:{a['id']}" for a in self.accounts()]
            + [f"acl:{d}" for d in APPROVED_ACL]
            + [f"file:{f}" for f in FIXTURES]
        )
        states = [self.resource_state(r) for r in resources]
        return {"resources": states, "state_hash": canonical_hash([s["state_hash"] for s in states])}

    def snapshot(self, resource: str) -> str:
        state = self.resource_state(resource)
        kind, _, key = resource.partition(":")
        body = dict(state["state"])
        if kind == "file":
            body["content"] = self.read_live(key).decode("utf-8", "surrogateescape")
        if kind == "sessions":
            rows = self.db.execute(
                "SELECT token_hash FROM sessions WHERE account_id=? AND active=1 AND origin!='verifier'",
                (key,),
            )
            body["full"] = [r["token_hash"] for r in rows]
        snapshot_id = f"snap_{uuid.uuid4().hex[:16]}"
        self.db.execute(
            "INSERT INTO snapshots VALUES (?,?,?,?)",
            (snapshot_id, resource, state["state_hash"], json.dumps(body)),
        )
        return snapshot_id

    def restore_snapshot(self, snapshot_id: str) -> str:
        row = self.db.execute("SELECT * FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
        if not row:
            raise LabError(404, "unknown_snapshot", "Snapshot does not exist")
        kind, _, key = row["resource"].partition(":")
        body = json.loads(row["body"])
        if kind == "account":
            self.db.execute("UPDATE accounts SET status=? WHERE id=?", (body["status"], key))
        elif kind == "sessions":
            self.db.executemany(
                "UPDATE sessions SET active=1 WHERE token_hash=?", [(t,) for t in body["full"]]
            )
        elif kind == "acl":
            self.db.execute("DELETE FROM acl WHERE doc_id=?", (key,))
            self.db.executemany("INSERT INTO acl VALUES (?,?)", [(key, a) for a in body["accounts"]])
        elif kind == "file":
            self.write_live(key, body["content"].encode("utf-8", "surrogateescape"))
        return row["resource"]

    # ---- event log ------------------------------------------------------------------
    def emit(self, run_id: str | None, **event: Any) -> str:
        event_id = f"lab_{uuid.uuid4().hex[:20]}"
        body = {"source_event_id": event_id, "timestamp": now(), "lab_run_id": run_id, **event}
        self.db.execute(
            "INSERT INTO log(id, run_id, body) VALUES (?,?,?)", (event_id, run_id, json.dumps(body))
        )
        return event_id

    def events(self, run_id: str) -> list[dict[str, Any]]:
        rows = self.db.execute("SELECT body FROM log WHERE run_id=? ORDER BY seq", (run_id,))
        return [json.loads(r["body"]) for r in rows]
