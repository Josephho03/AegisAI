import { act, cleanup, fireEvent, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, beforeEach, expect, test, vi } from "vitest";
import { server, session, show } from "./helpers";
import type { Activity, Detection, Ev, LabRunDetail, Scenarios } from "../src/api/types";
import { Rules } from "../src/pages/Rules";
import { Build } from "../src/range/Build";
import { project, Scene, type View } from "../src/range/engine";
import { HoldButton } from "../src/range/HoldButton";
import { Library } from "../src/range/Library";
import { bearing, Radar } from "../src/range/radar";
import { usePlayback } from "../src/range/playback";
import { type Beat, scene, story } from "../src/range/story";

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  Element.prototype.scrollTo = () => {}; // jsdom has no layout to scroll
});
beforeEach(() => { session.permissions = ["read", "investigate", "respond", "admin"]; });
afterEach(() => { vi.useRealTimers(); cleanup(); });

const event = (id: string, extra: Partial<Ev> = {}): Ev => ({ id, timestamp: "2026-01-01T10:00:00Z", received_at: "", event_type: "auth", action: "login", outcome: "failure", asset_id: "asset-identity", identity_id: "acct-devin", source: "lab", source_type: "lab", content_hash: "", fields: { device: "unrecognized-device" }, ...extra });
const step = (id: number, kind: string, message: string, status?: string): Activity => ({ id, kind, message, incident_id: "inc_1", lab_run_id: "run_1", at: "2026-01-01T10:00:02Z", data: status ? { status } : {} });
const detection = { id: "det_1", detector: "R-AUTH-01", title: "Many failed sign-ins followed by success", event_ids: ["e1", "e2"], created_at: "2026-01-01T10:00:01Z", asset_id: "asset-identity", techniques: [{ id: "T1110.001", framework: "ATT&CK", name: "Password Guessing", tactics: ["credential-access"], url: "#" }] } as unknown as Detection;
const incident = { id: "inc_1", ref: "INC-0001", status: "AWAITING_APPROVAL", title: "x", incident_type: "account_compromise", severity: "high", asset_ids: ["asset-identity"] };
const run = (extra: Partial<LabRunDetail> = {}) => ({ id: "run_1", scenario: "LAB-01", status: "completed", incidents: [incident], events: [event("e1"), event("e2", { outcome: "success" })], detections: [detection],
  timeline: [step(1, "incident.created", "INC-0001 opened: x"), step(2, "incident.status", "INC-0001: Waiting", "AWAITING_APPROVAL")], ...extra } as unknown as LabRunDetail);

test("the attack story shows only what was recorded, in order", () => {
  const beats = story(run(), null);
  expect(beats.map((b) => b.tag)).toEqual(["SIGN-IN REFUSED", "SIGN-IN", "DETECTED", "INCIDENT", "WAITING FOR YOU"]);
  expect(story(run({ status: "running", incidents: [] }), null)).toEqual([]); // nothing is shown before anything is recorded
});

test("a target is not drawn as safe until the incident is proven resolved", () => {
  const beats = story(run({ timeline: [...run().timeline, step(3, "incident.status", "INC-0001: Running", "EXECUTING"), step(4, "incident.status", "INC-0001: Checking", "VERIFYING"), step(5, "incident.status", "INC-0001: Proven", "RESOLVED")] }), null);
  const looks = beats.map((_, i) => scene(beats, i + 1).looks["asset-identity"]);
  expect(looks).toEqual([undefined, "hit", "hit", "hit", "hit", "busy", "busy", "safe"]);
  expect(scene(beats, 1).techniques).toEqual([]);
  expect(scene(beats, 3).techniques.map((t) => t.id)).toEqual(["T1110.001"]);
});

test("a document is not called altered before the change is recorded", () => {
  const read = { ...run().events[1]!, id: "r", event_type: "document", action: "read", asset_id: "asset-documents", fields: { resource: "doc-payroll", device: "unrecognized-device" } }, change = { ...read, id: "c", event_type: "integrity", action: "check", outcome: "mismatch" as const };
  const beats = story(run({ events: [read, change] }), null);
  expect([scene(beats, 1).looks["asset-documents"], scene(beats, 1).altered.has("asset-documents")]).toEqual(["hit", false]);
  expect(scene(beats, 2).altered.has("asset-documents")).toBe(true);
});

test("a place that was only read is safe again when the way in is closed, and not before", () => {
  const read = { ...run().events[1]!, id: "r", event_type: "file_access", action: "read", asset_id: "asset-documents", fields: { resource: "doc-payroll", device: "unrecognized-device" } };
  const beats = story(run({ events: [...run().events, read], timeline: [...run().timeline, step(3, "incident.status", "INC-0001: Proven", "RESOLVED")] }), null);
  expect(scene(beats, beats.length - 1).looks["asset-documents"]).toBe("hit");
  expect(scene(beats, beats.length).looks).toEqual({ "asset-identity": "safe" });
});

test("a repair that failed its checks goes back to looking compromised", () => {
  const beats = story(run({ timeline: [step(1, "incident.status", "INC-0001: Checking", "VERIFYING"), step(2, "incident.status", "INC-0001: Failed", "ROLLBACK_PENDING")] }), null);
  expect(scene(beats, beats.length).looks["asset-identity"]).toBe("hit");
});

test("nearer things are drawn larger, and dragging cannot turn the scene upside down", () => {
  const s = new Scene(), view: View = { w: 1200, h: 800, left: 0, right: 0, top: 0, bottom: 0 };
  s.still = true; s.view = view; s.step(0.05);
  const far = project([-2.7, 1.75, 0], s.cam, view), near = project([-1.7, -2.1, 0], s.cam, view);
  expect(Math.sign(near[2] - far[2])).toBe(Math.sign(near[3] - far[3]));
  for (let i = 0; i < 400; i++) s.turn(40, 40);
  s.step(0.05);
  expect(s.cam.pitch).toBeGreaterThan(0); expect(s.cam.pitch).toBeLessThan(Math.PI / 2);
});

test("a source always has the same place on the wall, and one alarm marks it", () => {
  expect(bearing("203.0.113.9")).toBe(bearing("203.0.113.9"));
  expect(bearing("203.0.113.9")).not.toBe(bearing("203.0.113.8"));
  const r = new Radar();
  r.hit("a", "x", "refused"); r.hit("a", "x", "alarm"); r.hit("a", "x", "ok");
  expect(r.marks.get("a")).toEqual({ n: 3, ok: 1, alarm: true });
  r.reset(); expect(r.marks.size).toBe(0);
});

test("launching needs a hold with a pointer and one press on a keyboard", async () => {
  vi.useFakeTimers();
  const fire = vi.fn();
  show(<HoldButton onFire={fire}>Launch LAB-02</HoldButton>);
  const button = screen.getByRole("button");
  fireEvent.pointerDown(button, { button: 0 }); vi.advanceTimersByTime(200); fireEvent.pointerUp(button); fireEvent.click(button, { detail: 1 });
  expect(fire).not.toHaveBeenCalled();
  fireEvent.pointerDown(button, { button: 0 }); vi.advanceTimersByTime(700); fireEvent.pointerUp(button); fireEvent.click(button, { detail: 1 });
  expect(fire).toHaveBeenCalledTimes(1);
  fireEvent.click(button, { detail: 0 });
  expect(fire).toHaveBeenCalledTimes(2);
});

const rules = { built_in: [], own: [], techniques: [], groups: ["account", "ip", "asset", ""], opens_incidents: false };
test("a rule cannot be turned on until this exact version was tested", async () => {
  const calls = server({ "GET /rules": rules, "POST /rules/test": { days: 30, events: 12, capped: false, alerts: 2, busiest_day: 1, sample: [] }, "POST /rules": { id: "r1" } });
  show(<Rules />, "/rules?new=type%3Aauth");
  const on = await screen.findByRole("button", { name: "Turn it on" });
  await userEvent.type(screen.getByLabelText("Name"), "Failed sign-ins");
  expect(on).toHaveProperty("disabled", true);
  await userEvent.click(screen.getByRole("button", { name: "Test on past events" }));
  expect(await screen.findByText(/on the busiest day/)).toBeTruthy();
  expect(on).toHaveProperty("disabled", false);
  await userEvent.type(screen.getByLabelText(/Events to count/), " outcome:failure");
  expect(on).toHaveProperty("disabled", true);
  expect(calls.some((c) => c.method === "POST" && c.url === "/rules")).toBe(false);
});

test("someone who jumped to the end stays there while the run is still being recorded", () => {
  const beats = (n: number) => Array.from({ length: n }, (_, i) => ({ key: String(i), ms: 500 }) as unknown as Beat);
  const { result, rerender } = renderHook(({ b }) => usePlayback("run_1", b, true, () => undefined), { initialProps: { b: beats(4) } });
  act(() => result.current.seek(4));
  rerender({ b: beats(9) });
  expect([result.current.at, result.current.playing]).toEqual([9, false]);
  act(() => result.current.seek(2));
  rerender({ b: beats(12) });
  expect(result.current.at).toBe(2);
});

const attacks = { items: ["LAB-05", "LAB-06"].map((id) => ({ id, title: `Title of ${id}`, asset: "", effect: "", response: "", verification: "", can_fail: false, busy: null, techniques: [], group: "Website", stages: 1, case: "", case_url: "", nodes: ["documents"], beaten: false })), state: null, error: "", mystery: null, modes: [{ id: "rule_only", label: "Rules", detail: "" }, { id: "ai_assisted", label: "AI-assisted", detail: "" }] } as unknown as Scenarios;
test("an opened recording brings its own attack along, so the launch button names what is on the screen", async () => {
  const recorded = { ...run(), scenario: "LAB-06", mode: "ai_assisted", seed: 1 };
  server({ "GET /lab/runs": { items: [recorded] }, "GET /lab/runs/run_1": recorded });
  show(<Library d={attacks} tabs={null} />, "/lab?run=run_1");
  expect(await screen.findByRole("button", { name: /Launch LAB-06/ })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: /LAB-05/ })); // a choice of one's own wins
  expect(await screen.findByRole("button", { name: /Launch LAB-05/ })).toBeTruthy();
});

test("the verdict on your own attack waits until the attack has been shown", async () => {
  const move = { id: "guess", label: "Guess a password", detail: "", node: "identity", params: [] };
  const recorded = { ...run(), scenario: "CUSTOM", mode: "rule_only", seed: 1, steps: [{ move: "guess" }], report: { seen: 0, total: 1, first_alert_s: null, steps: [{ move: "guess", label: "Guess a password", events: 12, caught_by: [], quiet: false, tip: "", rule: null }] } };
  server({ "GET /lab/drills": { moves: [move], presets: [{ id: "p", name: "First plan", why: "", steps: [{ move: "guess" }] }], max_steps: 6, choices: [], hint_cost: 10, responses: [], open: null, ranks: [], board: {} }, "GET /lab/runs": { items: [recorded] }, "GET /lab/runs/run_1": recorded });
  show(<Build d={attacks} tabs={null} />, "/lab?view=build&run=run_1");
  expect(await screen.findByText("0 of 1")).toBeTruthy(); // an older run opens at its end
  const reel = screen.getByLabelText("Position in the recording");
  fireEvent.change(reel, { target: { value: "0" } });
  await waitFor(() => expect(screen.queryByText("0 of 1")).toBeNull());
  fireEvent.change(reel, { target: { value: reel.getAttribute("max") } });
  expect(await screen.findByText("0 of 1")).toBeTruthy();
});

test("a custom attack opened from its address shows its own plan, and can still be changed", async () => {
  const move = { id: "guess", label: "Guess a password", detail: "", node: "identity", params: [{ name: "tries", min: 1, max: 40, start: 12, unit: "tries" }] };
  const recorded = { ...run(), scenario: "CUSTOM", mode: "rule_only", seed: 1, steps: [{ move: "guess", tries: 33 }], report: null };
  server({ "GET /lab/drills": { moves: [move], presets: [{ id: "p", name: "First plan", why: "", steps: [{ move: "guess", tries: 7 }] }], max_steps: 6, choices: [], hint_cost: 10, responses: [], open: null, ranks: [], board: {} }, "GET /lab/runs": { items: [recorded] }, "GET /lab/runs/run_1": recorded });
  show(<Build d={attacks} tabs={null} />, "/lab?view=build&run=run_1");
  const dial = await screen.findByRole("slider", { name: "Guess a password: tries" });
  await waitFor(() => expect(dial).toHaveProperty("value", "33"));
  fireEvent.change(dial, { target: { value: "20" } });
  expect(screen.getByRole("slider", { name: "Guess a password: tries" })).toHaveProperty("value", "20");
});
