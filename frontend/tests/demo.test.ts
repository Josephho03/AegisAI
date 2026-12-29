import { expect, test } from "vitest";
import { Recording, START, type Tape, unfold } from "../demo/server";
import { search } from "../demo/search";
import type { Drills, Ev, Incident, IncidentRow, LabRunDetail, Mystery, Scenarios } from "../src/api/types";

const files = import.meta.glob<string>("../demo/recording/*.json", { query: "?raw", import: "default", eager: true });
const tape = (name: string) => JSON.parse(files[`../demo/recording/${name}.json`]!) as Tape;
const open = (name: string) => Promise.resolve(tape(name));
const start = async () => { const r = new Recording(open, { ...START }); await r.ready(); return r; };
const get = <T,>(r: Recording, path: string) => { const a = r.read(path); expect(a.status, path).toBe(200); return a.body as T; };
const waiting = (r: Recording) => get<{ items: IncidentRow[] }>(r, "/incidents?size=50").items.filter((i) => i.status === "AWAITING_APPROVAL").map((i) => get<Incident>(r, `/incidents/${i.id}`));

/** Does what a visitor does: press approve wherever the page offers it, in the given order, until nothing is left. */
async function finish(r: Recording, last: boolean) {
  for (let i = 0; i < 16; i++) {
    const open = waiting(r).flatMap((d) => d.plans[0]!.actions.filter((a) => a.status === "PROPOSED"));
    if (!open.length) return;
    let next;
    for (const a of last ? [...open].reverse() : open) {
      const answer = await r.send(`/actions/${a.id}/approve`, {});
      if (answer.status === 200) { next = a; break; }
      expect(JSON.stringify(answer.body)).toContain("one after another");  // too many repairs to record every order
    }
    if (!next) break;
    expect((await r.send(`/actions/${next.id}/execute`, {})).status).toBe(200);
  }
  throw new Error("The repairs never ended");
}

test.each(Array.from({ length: 12 }, (_, i) => `LAB-${String(i + 1).padStart(2, "0")}`))("%s can be launched and finished in any order", async (scenario) => {
  for (const last of [false, true]) {
    const r = await start();
    expect(get<Scenarios>(r, "/lab/scenarios").items.every((s) => !s.busy)).toBe(true);
    const run = (await r.send("/lab/runs", { scenario, mode: "ai_assisted", seed: 1, inject_failure: false })).body as { id: string };
    await finish(r, last);
    const incidents = get<LabRunDetail>(r, `/lab/runs/${run.id}`).incidents;
    expect(incidents.length).toBeGreaterThan(0);
    for (const i of incidents) {
      const d = get<Incident>(r, `/incidents/${i.id}`);
      expect(d.status).toBe("RESOLVED");
      expect(d.checks.length && d.checks.every((c) => c.passed)).toBeTruthy();
      for (const part of ["evidence", "audit", "similar", "report"]) get(r, `/incidents/${i.id}/${part}`);
    }
    await r.send("/lab/reset", { confirm: "RESET" });
    expect(waiting(r)).toHaveLength(0);
  }
});

test("only the visitor's own wins are counted, they add up, and a reset clears them", async () => {
  const r = await start(), beaten = () => get<Scenarios>(r, "/lab/scenarios").items.filter((s) => s.beaten).map((s) => s.id);
  const ids = get<Scenarios>(r, "/lab/scenarios").items.map((s) => s.id);
  expect(ids).toEqual([...ids].sort());
  expect(beaten()).toEqual([]);
  expect(get<{ total: number }>(r, "/lab/runs?size=12").total).toBe(0);
  for (const scenario of ["LAB-01", "LAB-07"]) {
    await r.send("/lab/runs", { scenario, mode: "ai_assisted", seed: 1, inject_failure: false });
    expect(beaten()).not.toContain(scenario); // launched, not yet repaired
    await finish(r, false);
    expect(beaten()).toContain(scenario);
  }
  expect(beaten()).toEqual(["LAB-01", "LAB-07"]);
  expect(get<Scenarios>(r, "/lab/scenarios").items.every((s) => !s.busy)).toBe(true); // a reset would cost the visitor the score
  await r.send("/lab/reset", { confirm: "RESET" });
  expect(beaten()).toEqual([]);
});

test("every ready-made plan plays back with its own report", async () => {
  const presets = get<Drills>(await start(), "/lab/drills").presets;
  expect(presets.length).toBeGreaterThan(3);
  for (const plan of presets) {
    const r = await start();
    const steps = plan.steps.map((s) => Object.fromEntries(Object.entries(s).reverse())); // the page may send the parts in another order
    const run = (await r.send("/lab/drills/custom", { steps, mode: "rule_only", seed: 1 })).body as { id: string };
    const report = get<LabRunDetail>(r, `/lab/runs/${run.id}`).report!;
    expect(report.steps).toHaveLength(plan.steps.length);
    expect(report.seen).toBe(report.steps.filter((s) => s.caught_by.length).length);
    await finish(r, false);
  }
  const r = await start();
  expect((await r.send("/lab/drills/custom", { steps: [{ move: "guess", tries: 5, minutes: 1 }], mode: "rule_only", seed: 1 })).status).toBe(409);
});

test("the recorded mystery hides the answer, gives hints and grades like the real server", async () => {
  const stage = async () => { const r = await start(), run = (await r.send("/lab/drills/mystery", {})).body as { id: string }; return { r, id: run.id }; };
  const { r, id } = await stage(), page = () => get<Mystery>(r, `/lab/drills/${id}`);
  expect(page().events.some((e) => e.hostile)).toBe(false);
  await r.send(`/lab/drills/${id}/hint`, {});
  expect([page().hints.length, page().hints_left]).toEqual([1, 2]);
  await r.send(`/lab/drills/${id}/answer`, {}); // gives up
  expect([page().result!.score, page().result!.hints, page().result!.answer.attack]).toEqual([0, 1, ""]);
  const hidden = page().events.find((e) => e.hostile)!.id;

  const second = await stage(), again = () => get<Mystery>(second.r, `/lab/drills/${second.id}`), truth = unfold(tape("MYSTERY"), unfold(tape("base"))).mystery!;
  await second.r.send(`/lab/drills/${second.id}/answer`, { attack: truth.attack, event_id: hidden, response: "none of these" });
  expect(again().result!.parts.map((p) => p.points)).toEqual([50, 25, 0]);
  expect(again().result!.score).toBe(75);
  expect(get<Drills>(second.r, "/lab/drills").board).toMatchObject({ points: 75, played: 1, best: 75 });
  await finish(second.r, false);
  expect(again().result!.score).toBe(75);
});

test.each(["LAB-02", "LAB-11"])("%s: a failed repair is rolled back and can be made again", async (scenario) => {
  const r = await start();
  await r.send("/lab/runs", { scenario, mode: "ai_assisted", seed: 1, inject_failure: true });
  const [first] = waiting(r), action = first!.plans[0]!.actions[0]!;
  await r.send(`/actions/${action.id}/execute`, {});
  const failed = get<Incident>(r, `/incidents/${first!.id}`);
  expect(failed.status).toBe("ROLLBACK_PENDING");
  expect((await r.send(`/executions/${failed.plans[0]!.actions[0]!.execution!.id}/rollback`, {})).status).toBe(200);
  expect(get<Incident>(r, `/incidents/${first!.id}`).status).toBe("ROLLED_BACK");
  expect((await r.send(`/incidents/${first!.id}/reopen`, { reason: "Try again" })).status).toBe(200);
  expect((await r.send(`/incidents/${first!.id}/investigate`, {})).status).toBe(200);
  await finish(r, false);
  expect(get<Incident>(r, `/incidents/${first!.id}`).status).toBe("RESOLVED");
});

test("a real computer's file is put back", async () => {
  const r = await start();
  await r.send("/me/workspace", { workspace_id: "ws-live" });
  await finish(r, false);
  expect(get<{ items: IncidentRow[] }>(r, "/incidents?size=50").items.map((i) => i.status)).toEqual(["RESOLVED"]);
});

test("the search in the browser gives the real server's answers", () => {
  const base = unfold(tape("base")) as Tape & { searches: { q: string; total: number; ids: string[]; facets: Record<string, { value: string; count: number }[]>; events: number; signals: number }[] };
  const answer = (key: string) => base.blobs[base.nodes[0]!.answers[key]!], { events, names } = answer("/hunt") as { events: Ev[]; names: Record<string, string> };
  const fields = Object.keys((answer("/hunt/fields") as { fields: object }).fields);
  expect(base.searches.length).toBeGreaterThan(10);
  for (const s of base.searches) {
    const got = search(events, names, fields, s.q, 720, 1, Date.parse(base.nodes[0]!.at));
    expect([s.q, got.total, got.items.map((e) => e.id)]).toEqual([s.q, s.total, s.ids]);
    expect(got.histogram.reduce((n, b) => n + b.signals, 0)).toBe(s.signals);
    for (const [name, list] of Object.entries(s.facets)) expect(new Map(got.facets[name]!.map((f) => [f.value, f.count])).size).toBe(list.length);
  }
});

test("what was not recorded is refused in plain words", async () => {
  const r = await start();
  const no = await r.send("/analyst/query", { question: "What is the weather?", incident_id: null });
  expect(no.status).toBe(409);
  expect(JSON.stringify(no.body)).toContain("recorded");
  expect((await r.send("/policies", { settings: {} })).status).toBe(409);
});

test("every recording belongs to the start recording it points into", async () => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(files["../demo/recording/base.json"]!)), sum = [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
  for (const file of Object.keys(files)) { const name = file.split("/").at(-1)!.replace(".json", ""); if (name !== "base" && name !== "live") expect(tape(name).base, name).toBe(sum); }
});

test("the recording holds no keys, passwords or private paths", () => {
  for (const [file, text] of Object.entries(files)) {
    expect([...text.matchAll(/"csrf_token":\s*"([^"]*)"/g)].filter((m) => m[1] !== "recorded"), file).toEqual([]);
    for (const bad of [/recording-only-password/, /demo-execute|demo-scenario/, /\/root\/|\/home\/|scratchpad/, /\$argon2/, /[\w.]+@(?!aegis\.local|[\w-]+\.invalid)[\w-]+\.\w+/]) expect(text.match(bad)?.[0], `${file} ${bad}`).toBeUndefined();
  }
});
