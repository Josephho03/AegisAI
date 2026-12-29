/**
 * Answers the pages' requests from a recording, so the demo needs no server. scripts/record_demo.py made the
 * recording with the real API, worker, lab, sensor and AI model. A recording is a set of states: approving a repair
 * moves to the state that the real system reached after the same approval.
 */
import type { Asset, Audit, Drills, Ev, Graded, IncidentRow, LabRun, LabRunDetail, Mystery, Scenarios, Step } from "../src/api/types";
import { BadQuery, search } from "./search";

type Json = Record<string, unknown>;
type Post = { path: string; body: Json; answer: Json };
/** One mystery, with the real grading of every kind of answer: `<attack right> <line: first, part or none> <first step right> <hints used>`. */
type Solved = { id: string; attack: string; hostile: string[]; response: string; after: number; grades: Record<string, { result: Graded; board: Drills["board"] }> };
export type Tape = { nodes: { at: string; answers: Record<string, number>; moves: Record<string, number> }[]; posts: Post[]; blobs: unknown[]; mystery?: Solved; base?: string; in_order?: boolean };
type Said = { attack: string; event_id: string; response: string };
export type Place = { lab: boolean; run: string; node: number; live: number; said?: { grade: string; answer: Said; minutes: number } | null; began?: number; won?: string[] };
export type Reply = { status: number; body: unknown };

export const START: Place = { lab: true, run: "", node: 0, live: 0 };
const NOT_RECORDED = "This online demo is a recording, so it cannot do that. Run AegisAI on your own computer to try it.";
const BEFORE = " Recorded right after the attack, before any repair.";
const STATEFUL = ["/briefing", "/analyst/query"];
const ok = (body: unknown): Reply => ({ status: 200, body });
const refuse = (message = NOT_RECORDED, status = 409): Reply => ({ status, body: { error: { code: status === 404 ? "not_found" : "recorded_demo", message } } });
const has = (value: unknown, q: string) => String(value ?? "").toLowerCase().includes(q.toLowerCase());
const canon = (v: unknown) => JSON.stringify(v, (_, x: unknown) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));
const same = (a: Json, b: Json) => canon(a) === canon(b);

/** Puts the pieces that were stored once back where they belong. A piece always comes before what uses it. "^" is a piece of the base recording. */
export function unfold(tape: Tape, base?: Tape): Tape {
  const whole = (v: unknown): unknown => {
    if (!v || typeof v !== "object") return v;
    if (Array.isArray(v)) return v.map(whole);
    if ("^" in v) return base!.blobs[v["^"] as number];
    return "$" in v ? tape.blobs[v.$ as number] : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, whole(x)]));
  };
  tape.blobs.forEach((b, i) => { tape.blobs[i] = whole(b); });
  tape.posts = whole(tape.posts) as Post[];
  if (tape.mystery) tape.mystery = whole(tape.mystery) as Solved;
  return tape;
}

export class Recording {
  private tapes: Record<string, Tape> = {};
  constructor(private open: (name: string) => Promise<Tape>, public place: Place = START, private moved: (p: Place) => void = () => {}) {}

  async ready() {
    this.tapes.base ??= unfold(await this.open("base"));
    if (this.place.run) await this.load(this.place.run);
    if (!this.place.lab) await this.load("live");
  }
  private async load(name: string) { return (this.tapes[name] ??= unfold(await this.open(name), this.tapes.base)); }
  private move(to: Partial<Place>) {
    this.place = { ...this.place, ...to };
    if (this.finished && !this.won.includes(this.finished)) this.place = { ...this.place, won: [...this.won, this.finished] };
    this.moved(this.place);
  }
  /** The attacks this visitor has beaten. Each one starts from the base recording, so no recording can know about the others. */
  private get won() { return this.place.won ?? []; }
  /** The attack on the screen, once every incident it caused is resolved. That is the real server's rule. */
  private get finished() {
    if (!this.place.lab || !this.place.run.startsWith("LAB-")) return undefined;
    const run = this.get<LabRunDetail>(`/lab/runs/${this.get<{ items: LabRun[] }>("/lab/runs?size=12")!.items[0]!.id}`)!;
    return run.incidents.length && run.incidents.every((i) => i.status === "RESOLVED") ? run.scenario : undefined;
  }
  private get tape() { return this.tapes[this.place.lab ? this.place.run || "base" : "live"]!; }
  private get node() { return this.tape.nodes[this.place.lab ? this.place.node : this.place.live]!; }
  /** The clock of the recording, so "3 min ago" means what it meant then. */
  get now() { return Date.parse(this.node.at); }

  private get<T>(key: string): T | undefined {
    const at = this.node.answers[key];
    if (at !== undefined) return this.tape.blobs[at] as T;
    const base = this.tapes.base!, from = this.place.lab ? base.nodes[0]!.answers[key] : undefined;
    return from === undefined ? undefined : (base.blobs[from] as T);
  }

  read(path: string): Reply {
    const url = new URL(path, "http://demo"), p = url.searchParams, page = Number(p.get("page") ?? 1), key = url.pathname, q = p.get("q") ?? "";
    const cut = <T,>(items: T[], size: number) => ok({ items: items.slice((page - 1) * size, page * size), total: items.length, page, size });
    if (key.startsWith("/jobs/")) return ok({ status: "done", error: "" });
    if (key === "/incidents") {
      let rows = this.get<IncidentRow[]>(key) ?? [];
      for (const f of ["status", "stage", "owner", "benchmark"]) {
        const v = p.get(f), ids = v ? this.get<string[]>(`/incidents?${f}=${v}`) : undefined;
        if (ids) rows = rows.filter((r) => ids.includes(r.id));
        else if (v && f === "status") rows = rows.filter((r) => r.status === v);
      }
      if (p.get("severity")) rows = rows.filter((r) => r.severity === p.get("severity"));
      if (q) rows = rows.filter((r) => has(r.title, q) || has(r.ref, q) || has(JSON.stringify(r), q));
      const rank = ["low", "medium", "high", "critical"], by = p.get("sort") ?? "created", up = p.get("order") === "asc" ? 1 : -1;
      const of = (r: IncidentRow) => (by === "severity" ? rank.indexOf(r.severity) : by === "status" ? r.status : by === "number" ? r.ref : r.created_at);
      return cut([...rows].sort((a, b) => (of(a) < of(b) ? -up : of(a) > of(b) ? up : b.ref.localeCompare(a.ref))), Number(p.get("size") ?? 20));
    }
    if (key === "/assets") return cut((this.get<Asset[]>(key) ?? []).filter((a) => (!q || has(a.name, q) || has(a.owner, q) || has(a.id, q)) && ["health", "criticality"].every((f) => !p.get(f) || a[f as "health"] === p.get(f))), Number(p.get("size") ?? 25));
    if (key === "/audit") return cut((this.get<Audit[]>(key) ?? []).map((a) => (a.action === "lab.mystery_answered" && this.graded ? { ...a, details: { ...a.details, score: this.graded.result.score, hints: this.graded.result.hints } } : a)).filter((a) => (!q || [a.actor, a.action, a.entity_id, a.reason].some((v) => has(v, q))) && (!p.get("outcome") || a.outcome === p.get("outcome"))), 30);
    if (key === "/reports") return cut(this.get<unknown[]>(key) ?? [], 25);
    if (/^\/computers\/[^/]+\/files$/.test(key)) return cut((this.get<{ path: string; state: string }[]>(key) ?? []).filter((f) => (!p.get("show") || f.state === p.get("show")) && (!q || has(f.path, q))), 25);
    if (key === "/response/actions") return this.queue(p.get("queue") ?? "awaiting", page, Number(p.get("size") ?? 25));
    if (key === "/hunt") {
      const all = this.get<{ events: Ev[]; names: Record<string, string> }>(key)!, fields = Object.keys(this.get<{ fields: Json }>("/hunt/fields")!.fields);
      try { return ok(search(all.events, all.names, fields, q, Number(p.get("hours") ?? 24), page, this.now)); } catch (e) { if (e instanceof BadQuery) return refuse(e.message, 422); throw e; }
    }
    if (key === "/relationships") {
      const id = p.get("incident_id"), graph = this.get<{ nodes: { id: string }[]; edges: { relation: string; source_ref: string; target_ref: string }[] }>(id ? `${key}?incident_id=${id}` : key), relation = p.get("relation");
      if (!graph) return refuse("This is not part of the recording.", 404);
      const edges = graph.edges.filter((e) => !relation || e.relation === relation), used = new Set(edges.flatMap((e) => [e.source_ref, e.target_ref]));
      return ok({ nodes: graph.nodes.filter((n) => used.has(n.id)), edges });
    }
    // The base recording holds two finished attacks, so that the other pages are not empty. They are not the visitor's.
    // Every attack here starts from that recording, so none has to wait for a reset.
    if (key === "/lab/scenarios" && this.place.lab) { const all = this.get<Scenarios>(key)!; return ok({ ...all, items: all.items.map((s) => ({ ...s, busy: null, beaten: this.won.includes(s.id) })) }); }
    if (key === "/lab/runs" && this.place.lab) return cut((this.get<{ items: LabRun[] }>("/lab/runs?size=12")!.items).slice(0, this.place.run ? 1 : 0), Number(p.get("size") ?? 10));
    if (key === "/lab/drills" && this.graded) return ok({ ...this.get<Drills>(key)!, board: this.graded.board });
    if (this.graded && key === `/lab/drills/${this.tape.mystery!.id}`) {
      const { answer, minutes } = this.place.said!;
      return ok({ ...this.get<Mystery>(key)!, result: { ...this.graded.result, answer, minutes } });
    }
    const hit = this.get<unknown>(key + url.search);
    return hit === undefined ? refuse("This is not part of the recording.", 404) : ok(hit);
  }

  /** The real score for what this visitor answered. */
  private get graded() { return this.place.lab && this.place.said ? this.tape.mystery?.grades[this.place.said.grade] : undefined; }

  private solve(body: Partial<Said>): Reply {
    const m = this.tape.mystery!, answer = { attack: body.attack ?? "", event_id: body.event_id ?? "", response: body.response ?? "" };
    const line = answer.event_id === m.hostile[0] ? "first" : m.hostile.includes(answer.event_id) ? "part" : "none";
    const grade = `${Number(answer.attack === m.attack)} ${line} ${Number(answer.response === m.response)} ${this.place.node}`; // the state before the answer is the number of hints
    this.move({ node: m.after, said: { grade, answer, minutes: (Date.now() - (this.place.began ?? Date.now())) / 60_000 } });
    return ok({ job_id: "demo", status: "queued" });
  }

  private async launch(run: string): Promise<Reply> {
    await this.load(run);
    this.move({ run, node: 0, said: null, began: Date.now() });
    return ok(this.get<{ items: unknown[] }>("/lab/runs?size=12")!.items[0]);
  }

  private queue(name: string, page: number, size: number): Reply {
    const all = this.get<{ items: unknown[]; total: number }>(`/response/actions?queue=${name}`);
    return all ? ok({ ...all, items: all.items.slice((page - 1) * size, page * size), page, size }) : refuse("This is not part of the recording.", 404);
  }

  async send(path: string, body: Json): Promise<Reply> {
    if (["/me/guide", "/auth/logout"].includes(path)) return ok({ ok: true });
    if (path === "/me/workspace") {
      const live = body.workspace_id === "ws-live";
      if (live) await this.load("live");
      this.move({ lab: !live });
      return ok({ ok: true });
    }
    if (path === "/lab/runs") return this.launch(`${String(body.scenario)}${body.inject_failure ? "-drill" : ""}`);
    if (path === "/lab/drills/custom") {
      const plan = this.get<Drills>("/lab/drills")!.presets.find((x) => canon(x.steps) === canon(body.steps as Step[]));
      return plan ? this.launch(`CUSTOM-${plan.id}`) : refuse();
    }
    if (path === "/lab/drills/mystery") return this.launch("MYSTERY");
    if (this.place.run === "MYSTERY" && !this.place.said && path === `/lab/drills/${this.tape.mystery!.id}/answer`) return this.solve(body);
    if (path === "/lab/reset") { this.move({ run: "", node: 0, said: null, won: [] }); return ok({ job_id: "demo" }); }
    const next = this.node.moves[path];
    if (next !== undefined) { this.move(this.place.lab ? { node: next } : { live: next }); return ok({ job_id: "demo", status: "queued" }); }
    if (path.endsWith("/approve") && this.node.moves[path.replace(/approve$/, "execute")] !== undefined) return ok({ ok: true });
    if (this.tape.in_order && path.startsWith("/actions/")) return refuse("This demo recorded these repairs one after another. Start with the first one that is still open. On your own computer, any order works.");
    return this.answer(path, body);
  }

  /** What the model or the policy gateway answered to exactly this input. */
  private answer(path: string, body: Json): Reply {
    const find = (t: Tape) => t.posts.find((p) => p.path === path && same(p.body, body)), here = find(this.tape), stateful = STATEFUL.includes(path);
    if (here) {
      const late = stateful && (this.place.lab ? this.place.run && this.place.node > 0 : this.place.live > 0), note = path === "/briefing" ? "note" : "limitations";
      return ok(late ? { ...here.answer, [note]: `${String(here.answer[note] ?? "")}${BEFORE}` } : here.answer);
    }
    const general = this.place.lab ? find(this.tapes.base!) : undefined;
    if (general && !(path === "/briefing" || String(body.question ?? "").includes("attention"))) return ok(general.answer);
    return refuse(stateful || /draft|hijack/.test(path) ? "This online demo only has the AI's recorded answers. Pick one of the examples, or run AegisAI on your own computer to ask anything." : NOT_RECORDED);
  }
}
