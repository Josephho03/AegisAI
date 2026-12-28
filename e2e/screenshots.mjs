// Captures docs/screenshots from the running stack. It runs real lab scenarios first (resets the lab).
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "@playwright/test";
import { baseURL, password } from "./env.mjs";

const out = new URL("../docs/screenshots/", import.meta.url).pathname;
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
const setup = await browser.newContext({ baseURL });
const page = await setup.newPage();
await page.goto("/login");
await page.getByLabel("Email").fill("responder@aegis.local");
await page.getByLabel("Password").fill(password);
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForURL("**/overview");
const get = async (path) => (await page.request.get(`/api/v1${path}`)).json();
const { csrf_token } = await get("/me");
const post = async (path, data = {}) => { const r = await page.request.post(`/api/v1${path}`, { data, headers: { "X-CSRF-Token": csrf_token } }); if (!r.ok()) throw new Error(`${path}: ${await r.text()}`); return r.json(); };
await post("/me/guide");
await post("/me/workspace", { workspace_id: "ws-lab" });
const until = async (fn) => { for (let i = 0; i < 120; i++) { const v = await fn(); if (v) return v; await page.waitForTimeout(250); } throw new Error("Timed out"); };
const reset = async () => { const { job_id } = await post("/lab/reset", { confirm: "RESET" }); await until(async () => (await get(`/jobs/${job_id}`)).status === "done"); };
const incident = (id) => get(`/incidents/${id}`);
async function run(scenario, mode, inject_failure = false) {
  const { id } = await post("/lab/runs", { scenario, mode, seed: 1, inject_failure });
  const done = await until(async () => { const r = await get(`/lab/runs/${id}`); return r.incident && ["AWAITING_APPROVAL", "RESOLVED"].includes(r.incident.status) && r; });
  return done.incident.id;
}
async function approveAll(id) {
  for (;;) {
    const action = (await incident(id)).plans[0].actions.find((a) => a.status === "PROPOSED");
    if (!action) return;
    await post(`/actions/${action.id}/approve`, { action_hash: action.action_hash, reason: "Matches the cited evidence and the runbook" });
    await post(`/actions/${action.id}/execute`);
    await until(async () => ["AWAITING_APPROVAL", "RESOLVED", "ROLLBACK_PENDING"].includes((await incident(id)).status));
  }
}
await reset();
const files = await run("LAB-03", "rule_only"); await approveAll(files);
const hijack = await run("LAB-04", "ai_assisted");
const failed = await run("LAB-02", "ai_assisted", true); await approveAll(failed);
const state = await setup.storageState();

async function shot(name, path, width = 1440, height = 900, before) {
  const context = await browser.newContext({ baseURL, storageState: state, viewport: { width, height }, deviceScaleFactor: 2 });
  const p = await context.newPage();
  await p.goto(path);
  await p.locator("h1").waitFor();
  await p.waitForTimeout(1200);
  if (before) { await before(p); await p.waitForTimeout(500); }
  await p.screenshot({ path: `${out}${name}.png` });
  await context.close();
}
await shot("incident-rollback", `/incidents/${failed}?tab=response`);
const exec = (await incident(failed)).plans[0].actions[0].execution.id;
await post(`/executions/${exec}/rollback`, { reason: "Verification failed after the restore" });
await until(async () => (await incident(failed)).status === "ROLLED_BACK");
await reset();
const live = await run("LAB-01", "ai_assisted");
const now = async (p) => { await p.getByRole("button", { name: "Back to now" }).click(); await p.waitForTimeout(1500); }; // the picture opens by playing what happened
await Promise.all([
  shot("overview", "/overview", 1440, 900, now), shot("overview-tablet", "/overview", 1024, 768, now), shot("overview-phone", "/overview", 390, 844),
  shot("incident-resolved", `/incidents/${files}`),
]);
await Promise.all([
  shot("hijack-denied", `/incidents/${hijack}?tab=response`),
  shot("approval", `/incidents/${live}?tab=response`, 1440, 900, (p) => p.getByRole("button", { name: "Review and approve" }).first().click()),
  shot("evaluation-safety", "/evaluation", 1440, 900, (p) => p.getByRole("tab", { name: "Agent safety" }).click()),
  shot("evaluation-detection", "/evaluation"),
]);
await Promise.all([shot("relationships", `/relationships?incident=${live}`), shot("incident-phone", `/incidents/${live}?tab=response`, 390, 844)]);
await reset();

// A full intrusion on the attack range, caught while the recording plays, then the screens that search and explain it.
const { id: intrusion } = await post("/lab/runs", { scenario: "LAB-05", mode: "ai_assisted", seed: 1, inject_failure: false });
await until(async () => { const r = await get(`/lab/runs/${intrusion}`); return r.incidents.length === 3 && r.incidents.every((i) => i.status === "AWAITING_APPROVAL"); });
const replay = (at) => async (p) => { const line = p.getByLabel("Position in the recording"); await p.waitForFunction(() => Number(document.querySelector(".scrub input")?.max) > 20); await line.fill(String(Math.round(Number(await line.getAttribute("max")) * at))); await p.getByRole("button", { name: "Continue" }).click(); await p.waitForTimeout(1500); };
await shot("lab", `/lab?run=${intrusion}`, 1600, 960, replay(0.3));
await shot("lab-phone", `/lab?run=${intrusion}`, 390, 844, replay(0.3));
await reset();
const { presets } = await get("/lab/drills"), slow = presets.find((x) => x.id === "slow");
const { id: own } = await post("/lab/drills/custom", { steps: slow.steps, mode: "rule_only", seed: 1 });
await until(async () => (await get(`/lab/runs/${own}`)).report);
await shot("build-your-own", `/lab?view=build&run=${own}`, 1600, 960, async (p) => { await p.getByLabel("Position in the recording").press("End"); await p.waitForTimeout(1500); });
await reset();
const { id: puzzle } = await post("/lab/drills/mystery");
await until(async () => (await get(`/lab/drills/${puzzle}`)).status === "solving");
await shot("mystery", `/lab?view=mystery&case=${puzzle}`, 1440, 1000, async (p) => { await p.getByLabel("Position in the recording").press("End"); await p.waitForTimeout(1200); });
await post(`/lab/drills/${puzzle}/answer`);
await until(async () => (await get(`/lab/runs/${puzzle}`)).status === "completed");
await reset();
await Promise.all([
  shot("hijack-range", "/lab?view=hijack", 1440, 900, async (p) => { await p.getByRole("button", { name: "Send it to the AI" }).click(); await p.waitForTimeout(3500); }),
  shot("hunt", "/hunt?q=outcome%3Afailure"), shot("coverage", "/coverage"),
  shot("rules", "/rules?new=type%3Aauth+outcome%3Afailure", 1440, 900, async (p) => { await p.getByLabel("Name").fill("Repeated failed sign-ins"); await p.getByRole("button", { name: "Test on past events" }).click(); await p.getByText("On your own events", { exact: false }).waitFor(); }),
]);
await post("/evaluations", { kind: "real_logs" }); // downloads the public logs the replay is made from
await until(async () => (await get("/replay")).ready);
await shot("wall-attacks", "/wall?view=attacks", 1600, 900, async (p) => { await p.getByRole("button", { name: "8×" }).click(); await p.waitForTimeout(9000); });
await reset();

// The guide, then a real file on this machine: changed, caught, approved and put back by the real sensor.
const guide = (name, act) => shot(name, "/settings", 1440, 900, async (p) => { await p.getByRole("button", { name: "Play the guide" }).click(); if (act) await act(p.getByRole("dialog")); await p.waitForTimeout(2200); });
await Promise.all([
  guide("guide"),
  guide("guide-hijack", async (d) => { await d.getByRole("button", { name: "Stop the hijack" }).click(); await d.getByRole("button", { name: "Let the AI suspend Mara" }).click(); }),
]);
await post("/me/workspace", { workspace_id: "ws-live" });
const folder = realpathSync(mkdtempSync(join(tmpdir(), "website-"))), file = join(folder, "settings.conf");
writeFileSync(file, "require_mfa: true\nsession_minutes: 30\n"); writeFileSync(join(folder, "index.html"), "<h1>Hello</h1>\n");
const made = await post("/computers", { name: "Demo computer" });
const sensor = spawn("python3", [new URL("../sensor/aegis_sensor.py", import.meta.url).pathname, "--server", baseURL, "--enroll", made.code, "--watch", folder, "--allow-restore", "--state", mkdtempSync(join(tmpdir(), "sensor-")), "--interval", "1"], { stdio: "ignore" });
try {
  const me = async () => (await get("/systems")).computers.find((c) => c.name === "Demo computer" && c.state === "online");
  const mine = await until(async () => { const c = await me(); return c?.counts.files === 2 && c; });
  await post(`/computers/${mine.id}/approve`, { reason: "My own files, reviewed" });
  await page.waitForTimeout(3000);
  writeFileSync(file, "require_mfa: false\nsession_minutes: 30\n");
  await until(async () => (await me())?.counts.changed === 1);
  await shot("my-systems", "/systems");
  const found = await until(async () => { const r = await get("/incidents"); return (r.items ?? r).find((i) => i.title === "Approved files changed on Demo computer" && i.status === "AWAITING_APPROVAL"); });
  await approveAll(found.id);
  await until(async () => (await incident(found.id)).status === "RESOLVED");
  await shot("real-file-restored", `/incidents/${found.id}`);
  await post(`/computers/${mine.id}/disconnect`);
} finally { sensor.kill(); await post("/me/workspace", { workspace_id: "ws-lab" }); }
await browser.close();
console.log(`Saved to ${out}`);
