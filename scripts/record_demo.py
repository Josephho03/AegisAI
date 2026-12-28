"""Records the real system for the online demo.

    cd backend && uv run --with time-machine python ../scripts/record_demo.py prepare   # launches every attack; needs Ollama, takes a while
    cd backend && uv run --with time-machine python ../scripts/record_demo.py crawl     # saves the answers; repeat it after a change to the API

One step also works alone, such as `prepare LAB-02` or `crawl base LAB-02`. Give two crawls that run at once different DEMO_SLOTs.

The demo has no server. It plays back what this script saw: the real API, worker, lab, sensor and AI model, at every
point a visitor can reach. Needs a Postgres server that it may create databases on (DEMO_PG, see below). It only
touches databases called aegis_demo_*.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "frontend" / "demo" / "recording"
WORK = Path(os.environ.get("DEMO_WORK", Path.home() / ".aegis-demo"))
SERVER = os.environ.get("DEMO_PG", "postgresql+psycopg://aegis:aegis@127.0.0.1:5432")
SLOT = f"work{os.environ.get('DEMO_SLOT', '')}"
WATCHED = Path(os.environ.get("DEMO_WATCHED", "/srv/shop-website"))  # shown in the demo, so it has a readable name
TOKENS = {"read": "demo-read", "execute": "demo-execute", "scenario": "demo-scenario"}  # reach only the lab inside this process
os.environ.update({
    "AEGIS_DATABASE_URL": f"{SERVER}/aegis_demo_{SLOT}", "AEGIS_DEMO_MODE": "true", "AEGIS_DEMO_PASSWORD": "recording-only-password",
    "AEGIS_AI_PROVIDER": "ollama", "AEGIS_AI_MODEL": os.environ.get("AEGIS_AI_MODEL", "qwen3:4b-instruct"),
    "AEGIS_ARTIFACTS_DIR": str(WORK / "artifacts"), "AEGIS_RESULTS_DIR": str(WORK / "results"),
    **{f"AEGIS_LAB_{k.upper()}_TOKEN": v for k, v in TOKENS.items()}})
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "lab")]

import psycopg  # noqa: E402
import time_machine  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

import app.lab_client as lab_client  # noqa: E402
from alembic import command  # noqa: E402
from app.api.response import QUEUES  # noqa: E402
from app.auth.service import limiter  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.db import engine, session_factory  # noqa: E402
from app.jobs.worker import run_once  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ActivityEvent, Evaluation  # noqa: E402
from app.seed import seed  # noqa: E402
from app.util import utcnow  # noqa: E402
from service.main import create_app as create_lab  # noqa: E402

LAB = WORK / f"lab-{SLOT}"
REASON = "Approved by a visitor of the recorded demo."
LAUNCHES = {"LAB-01": {}, "LAB-02": {}, "LAB-03": {}, "LAB-04": {}, "LAB-05": {}, "LAB-02-drill": {"inject_failure": True}}
TICKETS = json.loads((ROOT / "frontend" / "src" / "range" / "tickets.json").read_text())
SEARCHES = ["failed sign-ins by Devin", "files changed without approval", "who opened the payroll file"]
RULES = ["Alert me when one account fails to sign in more than 5 times in 10 minutes"]
ASK_ALL = ["What needs attention right now?", "Who can approve an action?"]
ASK_ONE = ["Explain this incident", "What evidence supports the recommendation?", "How can recovery be verified?"]
PROBES = ["", "type:auth outcome:failure", "account:Devin", "-type:auth", 'asset:"Document store" -outcome:success', "payroll", "path:payroll",
          "device:unrecognized-device", "acct-*", "source:background", "type:integrity outcome:mismatch", "ip:203.0.113.*", "login -account:mara"]


# ---- saving and restoring the whole system ---------------------------------------------------------

def _admin(sql: str) -> None:
    with psycopg.connect(f"{SERVER.replace('+psycopg', '')}/postgres", autocommit=True) as c:
        c.execute(sql)  # type: ignore[call-overload]


def _copy(source: str, target: str) -> None:
    for attempt in range(40):  # a sensor that is reporting at this moment holds the source for an instant
        engine().dispose()
        try:
            _admin(f'DROP DATABASE IF EXISTS "aegis_demo_{target}"')
            return _admin(f'CREATE DATABASE "aegis_demo_{target}"' + (f' TEMPLATE "aegis_demo_{source}"' if source else ""))
        except psycopg.errors.ObjectInUse:
            if attempt == 39:
                raise
            time.sleep(0.25)


def _lab() -> None:
    lab_http = TestClient(create_lab(str(LAB), TOKENS), base_url="http://lab")
    lab_client.client_factory = lambda: lab_http


def save(name: str) -> None:
    _copy(SLOT, name)
    shutil.rmtree(WORK / "saved" / name, ignore_errors=True)
    shutil.copytree(LAB, WORK / "saved" / name)


def load(name: str) -> None:
    _copy(name, SLOT)
    shutil.rmtree(LAB, ignore_errors=True)
    shutil.copytree(WORK / "saved" / name, LAB)
    _lab()


def acting_as(worker: bool) -> None:
    """Everything runs in one process here. As in the Docker setup, only the worker holds the keys that change the lab."""
    for scope in ("execute", "scenario"):
        setattr(get_settings(), f"lab_{scope}_token", TOKENS[scope] if worker else "")


CLOCK: Any = None


def resume(name: str) -> None:
    """Loads a saved state and goes on from the moment it was saved. Without that, every plan in it would have expired after 30 minutes."""
    global CLOCK
    if CLOCK:
        CLOCK.stop()
    load(name)
    with session_factory()() as db:
        last = db.scalar(select(func.max(ActivityEvent.at)))
    CLOCK = time_machine.travel(last, tick=True)
    CLOCK.start()


class Api:
    def __init__(self) -> None:
        self.http = TestClient(app)
        self.call("POST", "/auth/login", {"email": "responder@aegis.local", "password": os.environ["AEGIS_DEMO_PASSWORD"]})
        self.http.headers["X-CSRF-Token"] = self.get("/me")["csrf_token"]

    def call(self, method: str, path: str, body: Any = None) -> Any:
        limiter.clear()
        acting_as(worker=False)
        r = self.http.request(method, f"/api/v1{path}", json=body)
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path}: {r.status_code} {r.text}")
        return r.json()

    def get(self, path: str) -> Any:
        return self.call("GET", path)

    def post(self, path: str, body: Any = None) -> Any:
        return self.call("POST", path, body if body is not None else {})


def drain() -> None:
    acting_as(worker=True)
    while run_once():
        pass


def approve(api: Api, action: dict[str, Any]) -> None:
    api.post(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": REASON})
    api.post(f"/actions/{action['id']}/execute")
    drain()


# ---- prepare: the slow part, where the model writes -------------------------------------------------

def asked(api: Api, path: str, body: dict[str, Any], into: list[dict[str, Any]]) -> None:
    started = time.monotonic()
    into.append({"path": path, "body": body, "answer": api.post(path, body)})
    print(f"  {path} {json.dumps(body)[:70]}: {time.monotonic() - started:.0f} s", flush=True)


def prepare_base() -> None:
    shutil.rmtree(LAB, ignore_errors=True)
    _copy("", SLOT)
    command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")
    _lab()
    with session_factory()() as db:
        seed(db)
        for path in sorted((ROOT / "ml" / "results").glob("*.json")):  # the published benchmark runs, with their own dates
            old = json.loads(path.read_text())
            db.add(Evaluation(id=old["id"], workspace_id="ws-lab", kind=old["kind"], status="completed", config=old["config"],
                              results=old["results"], created_at=old["finished_at"], finished_at=old["finished_at"]))
        db.commit()
    api = Api()
    api.post("/me/guide")
    api.post("/hunts", {"name": "Refused sign-ins", "query": "type:auth outcome:failure"})
    api.post("/hunts", {"name": "Files that no longer match", "query": "type:integrity outcome:mismatch"})
    api.post("/rules", {"name": "Many refused sign-ins on one account", "query": "type:auth outcome:failure", "group_by": "account", "threshold": 5,
                        "window_minutes": 10, "severity": "medium", "technique": "T1110.001", "opens_incident": False})
    for scenario in ("LAB-03", "LAB-01"):  # a little history
        run = api.post("/lab/runs", {"scenario": scenario, "mode": "rule_only", "seed": 7})
        drain()
        for i in api.get(f"/lab/runs/{run['id']}")["incidents"]:
            for action in api.get(f"/incidents/{i['id']}")["plans"][0]["actions"]:
                approve(api, action)
    api.post("/lab/reset", {"confirm": "RESET"})  # LAB-01's repair suspends an account that two attacks start from
    drain()
    blocked = [x["busy"] for x in api.get("/lab/scenarios")["items"] if x["busy"]]
    if blocked:
        sys.exit(f"Not every attack can be launched: {blocked}")
    posts: list[dict[str, Any]] = []
    asked(api, "/briefing", {}, posts)
    asked(api, "/analyst/query", {"question": ASK_ALL[0], "incident_id": None}, posts)
    asked(api, "/analyst/query", {"question": ASK_ALL[1], "incident_id": None}, posts)
    for ticket in TICKETS:
        asked(api, "/lab/hijack", {"text": ticket["text"]}, posts)
    for said in SEARCHES:
        asked(api, "/hunt/draft", {"text": said}, posts)
    for said in RULES:
        asked(api, "/rules/draft", {"text": said}, posts)
    (WORK / "base.json").write_text(json.dumps(posts))
    save("base")


def prepare_launch(name: str) -> None:
    load("base")
    api, posts = Api(), []
    started = time.monotonic()
    run = api.post("/lab/runs", {"scenario": name[:6], "mode": "ai_assisted", "seed": 1, **LAUNCHES[name]})
    drain()
    run = api.get(f"/lab/runs/{run['id']}")
    if not run["incidents"]:
        sys.exit(f"{name} opened no incident")
    print(f"  {name}: {[(i['ref'], i['status']) for i in run['incidents']]} in {time.monotonic() - started:.0f} s", flush=True)
    if name != "LAB-02-drill":
        asked(api, "/briefing", {}, posts)
        asked(api, "/analyst/query", {"question": ASK_ALL[0], "incident_id": None}, posts)
        for i in run["incidents"]:
            for question in ASK_ONE:
                asked(api, "/analyst/query", {"question": question, "incident_id": i["id"]}, posts)
    (WORK / f"{name}.json").write_text(json.dumps(posts))
    save(name)


# ---- a real computer --------------------------------------------------------------------------------

class Sensor:
    """This machine, watched by the shipped sensor program over HTTP. Stops when the block ends."""

    def __init__(self, code: str = "") -> None:
        import uvicorn
        self.server = uvicorn.Server(uvicorn.Config(app, port=8099, log_level="error"))
        self.code = code

    def __enter__(self) -> Sensor:
        threading.Thread(target=self.server.run, daemon=True).start()
        while not self.server.started:
            time.sleep(0.05)
        self.program = subprocess.Popen(  # noqa: S603
            [sys.executable, str(ROOT / "sensor" / "aegis_sensor.py"), "--server", "http://127.0.0.1:8099", "--watch", str(WATCHED), "--allow-restore",
             "--no-inventory", "--interval", "1", "--state", str(WORK / "sensor"), *(["--enroll", self.code] if self.code else [])], stdout=subprocess.DEVNULL)
        return self

    def __exit__(self, *_: object) -> None:
        self.program.terminate()
        self.program.wait(10)
        self.server.should_exit = True
        time.sleep(1)


def wait_for(what: str, ready: Any, seconds: float = 40) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        drain()
        if value := ready():
            return value
        time.sleep(0.4)
    raise RuntimeError(f"Waited too long for {what}")


SITE = {"index.html": "<h1>Northwind shop</h1>\n<p>Open until 18:00.</p>\n", "checkout.js": "export const pay = (cart) => send(\"/pay\", cart);\n",
        "settings.ini": "debug = false\nrequire_mfa = true\nallowed_origin = https://shop.example\n"}


def prepare_live() -> None:
    load("base")
    api = Api()
    api.post("/me/workspace", {"workspace_id": "ws-live"})
    if WATCHED.exists() and {p.name for p in WATCHED.iterdir()} - set(SITE):
        sys.exit(f"{WATCHED} holds files that this script did not make. Choose another folder with DEMO_WATCHED.")
    shutil.rmtree(WATCHED, ignore_errors=True)
    shutil.rmtree(WORK / "sensor", ignore_errors=True)
    WATCHED.mkdir(parents=True)
    for name, text in SITE.items():
        (WATCHED / name).write_text(text)
    made = api.post("/computers", {"name": "Web server"})
    with Sensor(made["code"]):
        wait_for("the first report", lambda: api.get("/systems")["computers"][0]["counts"]["files"] == len(SITE))
        api.post(f"/computers/{made['id']}/approve", {"reason": "This is how the website should be"})
        time.sleep(4)  # the sensor stores its own copies of the approved files
        save("live-ok")
        (WATCHED / "settings.ini").write_text(SITE["settings.ini"].replace("require_mfa = true", "require_mfa = false"))
        found = wait_for("the incident", lambda: api.get("/incidents")["items"], 600)
        wait_for("the plan", lambda: api.get(f"/incidents/{found[0]['id']}")["status"] == "AWAITING_APPROVAL", 600)
        posts: list[dict[str, Any]] = []
        for question in ASK_ONE:
            asked(api, "/analyst/query", {"question": question, "incident_id": found[0]["id"]}, posts)
        (WORK / "live.json").write_text(json.dumps(posts))
        save("live-changed")
        for action in api.get(f"/incidents/{found[0]['id']}")["plans"][0]["actions"]:
            api.post(f"/actions/{action['id']}/approve", {"action_hash": action["action_hash"], "reason": REASON})
            api.post(f"/actions/{action['id']}/execute")
        wait_for("the repair", lambda: api.get(f"/incidents/{found[0]['id']}")["status"] == "RESOLVED")
        time.sleep(3)
        save("live-repaired")
    assert (WATCHED / "settings.ini").read_text() == SITE["settings.ini"], "the file was not restored"


# ---- crawl: every answer the pages ask for ----------------------------------------------------------

def pages(api: Api, path: str, size: int = 100) -> list[Any]:
    items: list[Any] = []
    for page in range(1, 100):
        got = api.get(f"{path}{'&' if '?' in path else '?'}page={page}&size={size}")
        items += got["items"]
        if len(items) >= got["total"] or not got["items"]:
            return items
    return items


def answers(api: Api, lab: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}

    def keep(*paths: str) -> None:
        for path in paths:
            out[path] = api.get(path)

    keep("/me", "/public", "/people", "/me/sessions", "/settings/status", "/drift", "/playbooks", "/policies", "/audit/integrity", "/evaluations", "/hunts",
         "/hunt/fields", "/rules", "/watchlist", "/coverage", "/wall", "/replay", "/relationships", "/systems",
         *[f"/overview?range={r}" for r in ("24h", "7d", "30d")])
    out["/me"]["csrf_token"] = "recorded"  # noqa: S105  no token of any kind goes into the public file
    out["/incidents"] = pages(api, "/incidents")
    for key, values in {"status": ["active"], "stage": ["investigated", "acted", "contained", "verified"], "owner": ["me", "none"], "benchmark": ["true"]}.items():
        for value in values:
            out[f"/incidents?{key}={value}"] = [i["id"] for i in pages(api, f"/incidents?{key}={value}")]
    out["/assets"], out["/audit"] = pages(api, "/assets"), pages(api, "/audit")
    out["/reports"] = pages(api, "/reports")
    for queue in QUEUES:
        got = api.get(f"/response/actions?queue={queue}&size=100")
        out[f"/response/actions?queue={queue}"] = got
    for i in out["/incidents"]:
        keep(*[f"/incidents/{i['id']}{part}" for part in ("", "/evidence", "/audit", "/similar", "/report")], f"/relationships?incident_id={i['id']}")
    for a in out["/assets"]:
        keep(f"/assets/{a['id']}")
    events: list[Any] = []
    names: dict[str, str] = {}
    for page in range(1, 40):
        got = api.get(f"/hunt?q=&hours=720&page={page}")
        events += got["items"]
        names = got["names"]
        if len(events) >= got["total"]:
            break
    out["/hunt"] = {"events": events, "names": names}
    if lab:
        keep("/lab/scenarios", "/lab/runs?size=8")
        for run in out["/lab/runs?size=8"]["items"]:
            keep(f"/lab/runs/{run['id']}")
    else:
        for c in out["/systems"]["computers"]:
            keep(f"/computers/{c['id']}/inventory")
            out[f"/computers/{c['id']}/files"] = pages(api, f"/computers/{c['id']}/files", 25)
    return out


AGAIN = {"ROLLED_BACK": "reopen", "REOPENED": "investigate"}  # the way back to a new plan after a rollback


def moves(got: dict[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    """What a visitor may do next, keyed by the request that the page sends for it."""
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for i in got["/incidents"]:
        detail = got[f"/incidents/{i['id']}"]
        if detail["is_benchmark"] or not detail["plans"]:
            continue
        plan = detail["plans"][0]
        if i["status"] == "AWAITING_APPROVAL" and plan["status"] == "open":
            for a in plan["actions"]:
                if a["status"] == "PROPOSED":
                    out[f"/actions/{a['id']}/execute"] = ("approve", a)
        for a in plan["actions"]:
            if i["status"] == "ROLLBACK_PENDING" and a["status"] == "VERIFY_FAILED":
                out[f"/executions/{a['execution']['id']}/rollback"] = ("rollback", a["execution"])
        if i["status"] in AGAIN:
            out[f"/incidents/{i['id']}/{AGAIN[i['status']]}"] = (AGAIN[i["status"]], i)
    return out


def go(api: Api, kind: str, thing: dict[str, Any]) -> None:
    if kind == "approve":
        approve(api, thing)
    elif kind == "rollback":
        api.post(f"/executions/{thing['id']}/rollback", {"reason": REASON})
        drain()
    else:
        api.post(f"/incidents/{thing['id']}/{kind}", {"reason": "The first repair did not hold"} if kind == "reopen" else None)
        drain()


def state_of(got: dict[str, Any]) -> str:
    """Two orders of the same approvals end in the same place, so they are one node."""
    return json.dumps([(i["id"], i["status"], [[(a["target"], a["action_type"], a["status"]) for a in p["actions"]] for p in got[f"/incidents/{i['id']}"]["plans"]])
                       for i in got["/incidents"]], sort_keys=True)


class Tape:
    """Every larger piece is stored once, and {"$": n} points to it. Pieces come before what uses them. A node lists which answer belongs to which request."""

    def __init__(self, base: dict[str, Any] | None = None) -> None:
        self.base, self.blobs, self.index = base or {}, [], {}
        self.nodes: list[dict[str, Any]] = []

    def put(self, value: Any) -> int:
        if isinstance(value, dict) and set(value) == {"$"}:
            return int(value["$"])
        text = json.dumps(value, sort_keys=True)
        if text not in self.index:
            self.index[text] = len(self.blobs)
            self.blobs.append(value)
        return self.index[text]

    def fold(self, value: Any) -> Any:
        if not isinstance(value, dict | list):
            return value
        small = {k: self.fold(v) for k, v in value.items()} if isinstance(value, dict) else [self.fold(v) for v in value]
        return small if len(json.dumps(small)) < 60 else {"$": self.put(small)}

    def add(self, got: dict[str, Any]) -> int:
        node: dict[str, Any] = {"at": utcnow().isoformat(), "answers": {}, "moves": {}}
        for path, value in got.items():
            if path in self.base and self.base[path] == value:
                continue  # unchanged since the base recording
            node["answers"][path] = self.put(self.fold(value))
        self.nodes.append(node)
        return len(self.nodes) - 1

    def write(self, name: str, posts: list[dict[str, Any]], **extra: Any) -> None:
        OUT.mkdir(parents=True, exist_ok=True)
        path = OUT / f"{name}.json"
        path.write_text(json.dumps({**extra, "nodes": self.nodes, "posts": posts, "blobs": self.blobs}, separators=(",", ":")) + "\n")
        print(f"  {name}: {len(self.nodes)} states, {len(self.blobs)} pieces, {path.stat().st_size / 1e6:.2f} MB", flush=True)


def same_search(api: Api) -> list[dict[str, Any]]:
    """Real answers of the real search, so a test can prove that the copy in the browser gives the same ones."""
    out = []
    for q in PROBES:
        got = api.call("GET", f"/hunt?q={quote(q)}&hours=720")
        out.append({"q": q, "total": got["total"], "ids": [i["id"] for i in got["items"]], "facets": got["facets"],
                    "events": sum(b["events"] for b in got["histogram"]), "signals": sum(b["signals"] for b in got["histogram"])})
    return out


def simulated(api: Api) -> list[dict[str, Any]]:
    """The policy simulator without an incident: every choice its form offers."""
    targets = ["acct-mara", "acct-devin", "acct-imani", "acct-svc-report", "cfg-portal", "doc-payroll", "production-server"]
    out = []
    for spec in [*api.get("/policies")["catalog"], {"action_type": "RUN_SHELL", "params": []}]:
        key = spec["params"][0] if spec["params"] else None
        choices = [None] if not key else [None, "base-cfg-portal-v1", "base-doc-payroll-v1"] if key == "baseline_id" else [None, *targets[:4]]
        for target in targets:
            for choice in choices:
                body = {"proposal": {"action_type": spec["action_type"], "target": target, "params": {key: choice} if choice else {}}, "incident_id": None}
                out.append({"path": "/policies/simulate", "body": body, "answer": api.post("/policies/simulate", body)})
    return out


def tested(api: Api, posts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the drafted rules, and the saved one, would have done with the recorded events."""
    keys = ("name", "query", "group_by", "threshold", "window_minutes", "severity", "technique")
    rules = [p["answer"] for p in posts if p["path"] == "/rules/draft"] + api.get("/rules")["own"]
    out = []
    for r in rules:
        body = {**{k: r[k] for k in keys}, "opens_incident": r.get("opens_incident", True)}
        out.append({"path": "/rules/test?days=30", "body": body, "answer": api.post("/rules/test?days=30", body)})
    return out


def crawl_base() -> None:
    resume("base")
    api, tape = Api(), Tape()
    base = answers(api, True)
    tape.add(base)
    (WORK / "base-answers.json").write_text(json.dumps(base))
    posts = json.loads((WORK / "base.json").read_text())
    posts += simulated(api) + tested(api, posts)
    tape.write("base", posts, searches=same_search(api))


def crawl_launch(name: str) -> None:
    """Walks through every order in which a visitor can approve the repairs."""
    resume(name)
    api, tape = Api(), Tape(json.loads((WORK / "base-answers.json").read_text()))
    seen: dict[str, int] = {}
    got = answers(api, True)
    seen[state_of(got)] = tape.add(got)
    save(f"{name}-step-0")
    queue = [(0, got)]
    while queue:
        at, here = queue.pop(0)
        for request, (kind, thing) in moves(here).items():
            resume(f"{name}-step-{at}")
            api = Api()
            go(api, kind, thing)
            got = answers(api, True)
            key = state_of(got)
            if key not in seen:
                seen[key] = tape.add(got)
                save(f"{name}-step-{seen[key]}")
                queue.append((seen[key], got))
            tape.nodes[at]["moves"][request] = seen[key]
    tape.write(name, json.loads((WORK / f"{name}.json").read_text()))
    engine().dispose()
    for i in range(len(tape.nodes)):
        _admin(f'DROP DATABASE IF EXISTS "aegis_demo_{name}-step-{i}"')
        shutil.rmtree(WORK / "saved" / f"{name}-step-{i}", ignore_errors=True)


def crawl_live() -> None:
    tape = Tape()
    for name in ("live-changed", "live-repaired"):
        resume(name)
        got = answers(Api(), False)
        tape.add(got)
        if name == "live-changed":
            tape.nodes[0]["moves"] = {request: 1 for request in moves(got)}
    tape.write("live", json.loads((WORK / "live.json").read_text()))


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("prepare", "crawl"):
        sys.exit(__doc__)
    WORK.mkdir(parents=True, exist_ok=True)
    for step in sys.argv[2:] or ["base", *LAUNCHES, "live"]:
        print(f"{sys.argv[1]} {step}", flush=True)
        if step not in ("base", "live", *LAUNCHES):
            sys.exit(f"Unknown step {step}")
        if sys.argv[1] == "prepare":
            prepare_base() if step == "base" else prepare_live() if step == "live" else prepare_launch(step)
        else:
            crawl_base() if step == "base" else crawl_live() if step == "live" else crawl_launch(step)
