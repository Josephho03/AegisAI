// Takes the pictures of the user manual from a running AegisAI. It resets the lab first and uses its own test folder.
//   cd e2e && AEGIS_DEMO_PASSWORD=... BASE_URL=http://localhost:8080 node ../docs/manual/shots.mjs [names]
// With names, only the parts that make those pictures run.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { baseURL, password } from "../../e2e/env.mjs";
const { chromium } = createRequire(new URL("../../e2e/package.json", import.meta.url))("@playwright/test");

const out = new URL("./images/", import.meta.url).pathname, only = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
async function signIn(who) {
  const c = await browser.newContext({ baseURL }), p = await c.newPage();
  await p.goto("/login"); await p.getByLabel("Email").fill(`${who}@aegis.local`); await p.getByLabel("Password").fill(password); await p.getByRole("button", { name: "Sign in" }).click(); await p.waitForURL("**/overview");
  return [c, p];
}
const [setup, page] = await signIn("responder");
const get = async (path) => (await page.request.get(`/api/v1${path}`)).json();
const { csrf_token } = await get("/me");
const post = async (path, data = {}) => { const r = await page.request.post(`/api/v1${path}`, { data, headers: { "X-CSRF-Token": csrf_token } }); if (!r.ok()) throw new Error(`${path}: ${await r.text()}`); return r.json(); };
const until = async (fn, what = "") => { for (let i = 0; i < 160; i++) { const v = await fn(); if (v) return v; await page.waitForTimeout(250); } throw new Error(`Timed out: ${what}`); };
const reset = async () => { const { job_id } = await post("/lab/reset", { confirm: "RESET" }); await until(async () => (await get(`/jobs/${job_id}`)).status === "done", "reset"); };
const incident = (id) => get(`/incidents/${id}`);
await post("/me/guide"); await post("/me/workspace", { workspace_id: "ws-lab" });
const lab = await setup.storageState();

async function shot(name, path, { width = 1280, height = 800, before, state = lab, clip } = {}) {
  if (only.length && !only.includes(name)) return;
  const context = await browser.newContext({ baseURL, storageState: state, viewport: { width, height }, deviceScaleFactor: 2 });
  const p = await context.newPage();
  await p.addInitScript(() => sessionStorage.setItem("aegis-recap", "1"));
  await p.goto(path); await p.locator("h1").first().waitFor(); await p.waitForTimeout(1500);
  if (before) { await before(p); await p.waitForTimeout(700); }
  // Without the menu and the bar on top, which look the same on every page.
  const area = clip === "page" ? await p.evaluate(() => { const m = document.querySelector("main").getBoundingClientRect(), y = Math.ceil(document.querySelector(".top")?.getBoundingClientRect().bottom ?? 0); return { x: Math.ceil(m.x), y, width: innerWidth - Math.ceil(m.x), height: innerHeight - y }; }) : undefined;
  await (clip && !area ? p.locator(clip).first() : p).screenshot({ path: `${out}${name}.jpg`, type: "jpeg", quality: 82, clip: area });
  await context.close(); console.log(name);
}
async function start(scenario, mode = "ai_assisted") {
  const { id } = await post("/lab/runs", { scenario, mode, seed: 1, inject_failure: false });
  return until(async () => { const r = await get(`/lab/runs/${id}`); return r.incidents?.length && r.incidents.every((i) => ["AWAITING_APPROVAL", "RESOLVED"].includes(i.status)) && r; }, scenario);
}
async function approveAll(id) {
  for (;;) {
    const action = (await incident(id)).plans[0].actions.find((a) => a.status === "PROPOSED");
    if (!action) return;
    await post(`/actions/${action.id}/approve`, { action_hash: action.action_hash, reason: "The evidence supports this" });
    await post(`/actions/${action.id}/execute`);
    await until(async () => { const i = await incident(id); return i.plans[0].actions.find((a) => a.id === action.id)?.status === "VERIFIED" && ["AWAITING_APPROVAL", "RESOLVED"].includes(i.status); }, "repair");
  }
}
const part = async (names, work) => { if (!only.length || names.some((n) => only.includes(n))) await work(); };
const at = (share) => async (p) => { const line = p.getByLabel("Position in the recording"); await p.waitForFunction(() => Number(document.querySelector(".scrub input")?.max) > 5); await line.fill(String(Math.round(Number(await line.getAttribute("max")) * share))); await p.waitForTimeout(1500); };

await shot("login", "/login", { state: undefined });
await shot("guide", "/settings", { before: async (p) => { await p.getByRole("button", { name: "Play the guide" }).click(); await p.waitForTimeout(2200); } });

await part(["approve", "incident", "evidence", "resolved"], async () => {
await reset();
const drift = await start("LAB-02"), file = drift.incidents[0].id;
await shot("approve", `/incidents/${file}?tab=response`, { clip: "dialog[open], [role=dialog]", before: async (p) => { await p.getByRole("button", { name: "Review and approve" }).first().click(); await p.getByRole("dialog").getByRole("textbox").fill("The evidence supports this"); } });
await shot("incident", `/incidents/${file}`, { clip: "page", height: 900 });
await shot("evidence", `/incidents/${file}?tab=evidence`, { clip: "page", height: 520 });
await approveAll(file);
await shot("resolved", `/incidents/${file}`, { clip: "page", height: 860, before: async (p) => { await p.getByRole("heading", { name: "Why this is resolved" }).scrollIntoViewIfNeeded(); await p.mouse.wheel(0, 260); } });
});
let noor = (await get("/incidents?size=50")).items.find((i) => i.incident_type === "ransomware")?.id;
await part(["range", "replay", "overview-alarm", "overview", "report"], async () => {
await reset();
const ransom = await start("LAB-06"); noor = ransom.incidents[0].id;
await shot("range", `/lab?run=${ransom.id}`, { width: 1440, height: 860, before: at(0.6) });
await shot("replay", `/incidents/${noor}`, { height: 1100, before: at(0.35), clip: ".replay" });
await shot("overview-alarm", "/overview", { width: 1440, height: 860 });
await approveAll(noor);
await shot("overview", "/overview", { width: 1440, height: 860, before: async (p) => { await p.locator("button.tag", { hasText: "Document store" }).click(); } });
await shot("report", `/reports/${noor}`, { clip: "page", height: 760 });
});
await part(["build"], async () => {
await reset();
const drill = await get("/lab/drills"), slow = drill.presets.find((x) => x.name === "Low and slow");
const made = await post("/lab/drills/custom", { steps: slow.steps, mode: "rule_only", seed: 1 });
await until(async () => (await get(`/lab/runs/${made.id}`)).report, "custom attack");
await shot("build", `/lab?view=build&run=${made.id}`, { width: 1440, height: 860, before: at(1) });
});
await part(["mystery"], async () => {
await reset();
const quiet = await post("/lab/drills/mystery");
await until(async () => (await get(`/lab/drills/${quiet.id}`)).status === "solving", "mystery");
await shot("mystery", `/lab?view=mystery&case=${quiet.id}`, { height: 1250 });
await post(`/lab/drills/${quiet.id}/answer`, {});
await until(async () => (await get(`/lab/drills/${quiet.id}`)).status === "completed", "mystery end");
await reset();
});
await shot("hijack", "/lab?view=hijack", { height: 900, before: async (p) => { await p.getByRole("button", { name: "Send it to the AI" }).click(); await p.waitForTimeout(4000); } });
await Promise.all([shot("incidents", "/incidents", { clip: "page", height: 620 }), shot("hunt", "/hunt?q=outcome%3Afailure", { clip: "page", height: 720 }), shot("coverage", "/coverage", { clip: "page", height: 620 }), shot("rules", "/rules", { clip: "page", height: 700 })]);
await Promise.all([shot("playbooks", "/playbooks", { clip: "page", height: 620 }), shot("assets", "/assets", { clip: "page", height: 480 }), shot("relationships", `/relationships?incident=${noor}`, { clip: "page", height: 640 })]);
await Promise.all([shot("evaluation", "/evaluation", { clip: "page", height: 700 }), shot("audit", "/audit", { clip: "page", height: 560 }), shot("settings", "/settings", { clip: "page", height: 640 }), shot("analyst", "/analyst", { clip: "page", height: 560 })]);
await shot("response", "/response", { clip: "page", height: 520 }); await shot("wall", "/wall", { width: 1440, height: 810, before: (p) => p.waitForTimeout(3000) });
await part(["team", "policies"], async () => { const [boss] = await signIn("admin"); const state = await boss.storageState(); await shot("team", "/team", { state, clip: "page", height: 560 }); await shot("policies", "/policies", { state, clip: "page", height: 900 }); });

// A real file on this machine: changed, caught, approved and put back by the real sensor.
await part(["connect", "steps", "caught", "tried"], async () => {
await post("/me/workspace", { workspace_id: "ws-live" });
const folder = realpathSync(mkdtempSync(join(tmpdir(), "aegis-test-"))), note = join(folder, "notes.txt"), tidy = async () => { for (const c of (await get("/systems")).computers.filter((x) => x.name === "My laptop" && x.state !== "revoked")) await post(`/computers/${c.id}/disconnect`); };
await tidy();
await shot("connect", "/systems", { clip: "dialog[open], [role=dialog]", before: async (p) => { await p.getByRole("button", { name: "Connect a computer" }).first().click(); const d = p.getByRole("dialog"); await d.getByLabel("Name").fill("My laptop"); await d.getByRole("button", { name: "Create the command" }).click(); await d.getByText("Windows", { exact: true }).click(); await d.getByLabel("Folder to protect").fill("C:\\aegis-test"); } });
await tidy();
writeFileSync(note, "The door code is 4821\n"); writeFileSync(join(folder, "plan.txt"), "Buy milk\n");
const pc = await post("/computers", { name: "My laptop" });
const sensor = spawn("python3", [new URL("../../sensor/aegis_sensor.py", import.meta.url).pathname, "--server", baseURL, "--enroll", pc.code, "--watch", folder, "--allow-restore", "--state", mkdtempSync(join(tmpdir(), "sensor-")), "--interval", "1"], { stdio: "ignore" });
try {
  const me = async () => (await get("/systems")).computers.find((c) => c.id === pc.id);
  await until(async () => (await me())?.counts.files === 2, "files");
  await shot("steps", "/systems", { clip: "page", height: 1000 });
  await post(`/computers/${pc.id}/approve`, { reason: "My own files" }); await page.waitForTimeout(3000);
  writeFileSync(note, "The door code is 0000\n");
  await until(async () => (await me())?.counts.changed === 1, "change");
  const found = await until(async () => (await get("/incidents")).items.find((i) => i.title === "Approved files changed on My laptop" && i.status === "AWAITING_APPROVAL"), "incident");
  await shot("caught", `/incidents/${found.id}`, { clip: "page", height: 1000 });
  await approveAll(found.id);
  await until(async () => (await incident(found.id)).status === "RESOLVED", "resolved");
  await shot("tried", "/systems", { clip: "page", height: 1000 });
  await post(`/computers/${pc.id}/disconnect`);
} finally { sensor.kill(); await post("/me/workspace", { workspace_id: "ws-lab" }); }
});
await browser.close();
