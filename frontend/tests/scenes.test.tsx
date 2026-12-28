import { fireEvent, act, cleanup, renderHook, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, beforeEach, expect, test, vi } from "vitest";
import { server, session, show } from "./helpers";
import type { Computer, Ev, Move, Overview, SceneData, Step } from "../src/api/types";
import { FirstSteps, steps } from "../src/components/FirstSteps";
import OverviewPage from "../src/pages/Overview";
import { Systems } from "../src/pages/Systems";
import { restore, same } from "../src/range/Build";
import { arrange, MOST, Scene } from "../src/range/engine";
import { Mystery } from "../src/range/Mystery";
import { say } from "../src/range/say";
import { standing, useTimeMachine } from "../src/range/timeline";

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
beforeEach(() => { session.permissions = ["read", "investigate", "respond"]; session.lab = true; localStorage.clear(); sessionStorage.setItem("aegis-recap", "1"); });
afterEach(() => { cleanup(); vi.useRealTimers(); });

const T = (minutes: number) => new Date(Date.parse("2026-01-01T00:00:00Z") + minutes * 60_000).toISOString();
const system = (id: string, extra = {}) => ({ id, name: id, type: "computer", health: "healthy", last_seen: T(100), criticality: "medium", ...extra });
const data: SceneData = {
  from: T(0), to: T(100), total: 3, systems: [system("a"), system("b", { health: "unknown" })],
  events: [{ id: "e1", at: T(40), asset: "a", identity: null, who: "", fields: {}, type: "auth", action: "login", outcome: "failure", hostile: true }],
  incidents: [{ id: "i1", ref: "INC-0001", title: "Approved files changed", severity: "high", status: "RESOLVED", assets: ["a"], from: T(41), to: T(60), resolved: true }],
};

test("the picture of a past moment shows only what was true then", () => {
  const at = (m: number) => standing(data, Date.parse(T(m))).get("a")!.look;
  expect([at(30), at(50), at(61), at(99)]).toEqual(["calm", "hit", "safe", "calm"]);
  expect(standing(data, null).get("b")!.look).toBe("dark"); // not reporting now
  expect(standing(data, Date.parse(T(50))).get("b")!.look).toBe("calm"); // but nothing says it was silent back then
  const closed = { ...data, incidents: [{ ...data.incidents[0]!, status: "DISMISSED", resolved: false }] };
  expect(standing(closed, Date.parse(T(61))).get("a")!.look).toBe("calm"); // dismissed is not proven
});

test("moving to a moment pauses there, and the end means now", () => {
  const { result } = renderHook(() => useTimeMachine(new Scene([], false), data));
  expect(result.current.t).toBeNull();
  act(() => result.current.seek(Date.parse(T(50))));
  expect([result.current.t, result.current.playing]).toEqual([Date.parse(T(50)), false]);
  act(() => result.current.seek(Date.parse(T(100))));
  expect(result.current.t).toBeNull();
});

test("every system gets its own place in the picture", () => {
  const sites = arrange(Array.from({ length: MOST + 5 }, (_, i) => ({ id: `s${i}`, kind: "laptop" as const })));
  expect(sites).toHaveLength(MOST);
  expect(new Set(sites.map((s) => s.at.join())).size).toBe(MOST);
  expect(arrange([])).toEqual([]);
});

const overview: Overview = { generated_at: T(100), mystery: null, kpis: { assets: 1, assets_unhealthy: 0, assets_unknown: 0, active: 0, active_high: 0, mttc_seconds: null, mttc_n: 0, recovery_rate: null, recovery_n: 0, denied_actions: 0 }, series: [], severity: {}, lifecycle: ["detected", "investigated", "acted", "contained", "verified"].map((s) => ({ stage: s, label: s, count: 0 })), priority: [], activity: [], briefing: { lines: [], source: "Computed" } } as unknown as Overview;
test("the overview still works when the picture cannot be read", async () => {
  server({ "GET /overview": overview, "GET /assets": { items: [], total: 0 } });
  show(<OverviewPage />);
  expect(await screen.findByText("All quiet. Everything is as approved.")).toBeTruthy();
  expect(screen.queryByRole("slider")).toBeNull();
});

test("a click on a system shows what is known about it, and a way to practise", async () => {
  server({ "GET /overview": overview, "GET /assets": { items: [], total: 0 }, "GET /scene": { ...data, systems: [system("asset-portal", { name: "Sample portal", type: "web portal" })], events: [{ ...data.events[0], asset: "asset-portal", type: "integrity", action: "check", outcome: "mismatch", fields: { resource: "cfg-portal", changes: [{ field: "require_mfa" }] } }], incidents: [] } });
  show(<OverviewPage />);
  await userEvent.click(await screen.findByRole("button", { name: /Sample portal/ }));
  const card = within(screen.getByRole("complementary", { name: "Selected system" }));
  expect(card.getByText(/require_mfa no longer approved/)).toBeTruthy();
  expect(card.getByRole("link", { name: /Practice: configuration drift/ }).getAttribute("href")).toBe("/lab?attack=LAB-02");
  expect(screen.getByRole("slider", { name: "Moment to look at" })).toBeTruthy();
});

test("taking hold of the time slider stops the recording", async () => {
  server({ "GET /overview": overview, "GET /assets": { items: [], total: 0 }, "GET /scene": data });
  show(<OverviewPage />);
  const slider = await screen.findByRole("slider", { name: "Moment to look at" });
  if (!screen.queryByRole("button", { name: "Pause" })) await userEvent.click(screen.getByRole("button", { name: "Play what happened" }));
  expect(await screen.findByRole("button", { name: "Pause" })).toBeTruthy();
  fireEvent.pointerDown(slider);
  expect(await screen.findByRole("button", { name: "Play what happened" })).toBeTruthy();
});

const computer = (extra: Partial<Computer> = {}): Computer => ({ id: "sen_1", asset_id: "a", name: "Laptop", state: "online", platform: "Windows 11", version: "1.2.0", update: null, folders: ["C:\\work"], allow_restore: true, sources: { signins: "", error: "Not readable" }, last_seen: T(100), health: "healthy", counts: { files: 3, approved: 0, changed: 0, new: 3 }, inventory: { reported_at: T(99), approved: false, new: 0, unread: [] }, autostart: false, stopped_at: null, silent_since: null, tried: null, ...extra });
test("a setup step is ticked only by what the computer reported", () => {
  const done = (c: Computer) => steps(c).filter((s) => s.done).map((s) => s.id);
  expect(done(computer())).toEqual(["connect"]);
  expect(done(computer({ counts: { files: 3, approved: 2, changed: 1, new: 0 }, sources: { signins: "Windows Security log" }, autostart: true, tried: { id: "i", ref: "INC-0001", status: "AWAITING_APPROVAL" } }))).toEqual(["connect", "files", "signins", "auto"]);
  expect(done(computer({ tried: { id: "i", ref: "INC-0001", status: "RESOLVED" } }))).toContain("try");
  expect(done(computer({ tried: { id: "i", ref: "INC-0001", status: "DISMISSED" } }))).not.toContain("try");
});

test("the setup opens at the first missing step and gives the command for that computer", async () => {
  const hide = vi.fn();
  show(<FirstSteps c={computer()} onHide={hide} />);
  expect(screen.getByText(/Approve all files/)).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: /Make it start by itself/ }));
  expect(screen.getByText("python sensor/aegis_sensor.py --install --allow-restore")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Hide the steps for Laptop" }));
  expect(hide).toHaveBeenCalled();
  expect(localStorage.getItem("aegis-setup")).toBe('["sen_1"]');
});

test("a computer that still runs an old sensor says what to do", async () => {
  session.lab = false;
  server({ "GET /systems": { github_token: false, repositories: [], computers: [computer({ version: "1.1.1", update: "1.2.0" }), computer({ id: "sen_2", asset_id: "b", name: "New one" })] }, "GET /scene": data });
  show(<Systems />);
  expect((await screen.findAllByText("A newer sensor is ready."))).toHaveLength(1);
  expect(screen.getByText(/stop the sensor and start it again/)).toBeTruthy();
});

test("disconnected computers are out of the way, and a silent one is not explained away", async () => {
  session.lab = false;
  server({ "GET /systems": { github_token: false, repositories: [], computers: [computer({ state: "offline", silent_since: T(90) }), computer({ id: "sen_2", asset_id: "b", name: "Old one", state: "revoked" })] }, "GET /scene": data });
  show(<Systems />);
  expect(await screen.findByText(/An attacker could also have stopped the sensor/)).toBeTruthy();
  expect(screen.queryByRole("article", { name: "Old one" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Show 1 disconnected computer" }));
  expect(screen.getByRole("article", { name: "Old one" })).toBeTruthy();
});

const moves: Move[] = [{ id: "guess", label: "Guess", detail: "", node: "identity", params: [{ name: "tries", min: 1, max: 40, start: 12, unit: "tries" }, { name: "minutes", min: 1, max: 240, start: 2, unit: "minutes" }] }];
test("a saved attack is used only when the lab still knows every part of it", () => {
  const good = [{ move: "guess", tries: 12, minutes: 240 }];
  expect(restore(JSON.stringify(good), moves, 6)).toEqual(good);
  for (const bad of ["", "{}", "[]", JSON.stringify([{ move: "wipe" }]), JSON.stringify([{ ...good[0], minutes: 999 }]), JSON.stringify([{ ...good[0], extra: 1 }]), JSON.stringify(Array(7).fill(good[0]))]) expect(restore(bad, moves, 6)).toBeNull();
  expect(same([{ minutes: 240, tries: 12, move: "guess" } as unknown as Step], good as Step[])).toBe(true);
  expect(same([{ move: "guess", tries: 13, minutes: 240 }], good as Step[])).toBe(false);
});

const event = (id: string, extra: Partial<Ev> = {}): Ev & { hostile: boolean } => ({ id, timestamp: T(10), received_at: "", event_type: "auth", action: "login", outcome: "success", asset_id: "asset-identity", identity_id: "acct-mara", source: "lab", source_type: "lab", content_hash: "", fields: { device: "known-laptop" }, hostile: false, ...extra });
test("a log line says what the event says, in plain words", () => {
  const name = (id: string | null) => ({ "acct-mara": "Mara Ellison" })[id ?? ""] ?? "Someone", text = (e: Ev) => say(e, name).text;
  expect(text(event("1", { event_type: "integrity", action: "check", outcome: "mismatch", fields: { resource: "doc-contracts", readable: false } }))).toBe("The contracts are no longer readable");
  expect(text(event("2", { event_type: "network", action: "upload", fields: { bytes: 64_000_000, destination: "drop.invalid" } }))).toBe("Mara Ellison sent 64 MB to drop.invalid");
  expect(text(event("3", { event_type: "account_change", action: "create", fields: { role: "administrator" } }))).toBe("Mara Ellison, administrator, with no change ticket");
});

test("a mystery needs all three answers, and nothing marks the hostile line before that", async () => {
  const drills = { moves: [], presets: [], max_steps: 6, choices: [{ id: "LAB-01", title: "Suspicious sign-ins", effect: "x" }], hint_cost: 10, responses: [{ id: "suspend", label: "Suspend the account" }], open: "run_1", ranks: [], board: { points: 0, rank: "Trainee", next: null, played: 0, best: 0, solved: [], of: 10, recent: [] } };
  const open = { id: "run_1", scenario: "MYSTERY", status: "solving", actor: "responder@aegis.local", mode: "rule_only", events: [event("e1"), event("e2", { outcome: "failure" })], names: { "acct-mara": "Mara Ellison" }, hints: [], hints_left: 3, result: null, error: "" };
  const calls = server({ "GET /lab/drills": drills, "GET /lab/drills/run_1": open, "POST /lab/drills/run_1/answer": {} });
  show(<Mystery />, "/lab?view=mystery");
  const check = await screen.findByRole("button", { name: "Check my answer" });
  expect(check).toHaveProperty("disabled", true);
  expect(screen.queryByText("First hostile line")).toBeNull();
  await userEvent.click(screen.getByRole("radio", { name: "Suspicious sign-ins" }));
  await userEvent.click(screen.getByRole("radio", { name: "Suspend the account" }));
  expect(check).toHaveProperty("disabled", true);
  await userEvent.click(screen.getByRole("button", { name: /The attack began here: sign-in refused/ }));
  await userEvent.click(check);
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ attack: "LAB-01", event_id: "e2", response: "suspend" });
});
