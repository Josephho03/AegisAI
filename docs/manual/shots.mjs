// Takes the pictures of the user manual from a running AegisAI. It resets the lab first and uses its own test folder.
//   cd e2e && AEGIS_DEMO_PASSWORD=... BASE_URL=http://localhost:8080 node ../docs/manual/shots.mjs [names]
// With names, only the parts that make those pictures run.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { baseURL, password } from "../../e2e/env.mjs";
const { chromium } = createRequire(new URL("../../e2e/package.json", import.meta.url))("@playwright/test");

const out = new URL("./images/", import.meta.url).pathname, only = process.argv.slice(2);
mkdirSync(out, { recursive: true });
/** Where the numbered circles go, in percent of each picture. Measured on the page itself, so they stay right when a picture is taken again. */
const spots = `${out}marks.json`, found = (() => {
  try { return JSON.parse(readFileSync(spots, "utf8")); } catch (err) { if (err.code === "ENOENT") return {}; throw err; }
})();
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

async function shot(name, path, { width = 1280, height = 800, before, state = lab, clip, until: end, marks } = {}) {
  if (only.length && !only.includes(name)) return;
  const context = await browser.newContext({ baseURL, storageState: state, viewport: { width, height }, deviceScaleFactor: 2 });
  const p = await context.newPage();
  await p.addInitScript(() => sessionStorage.setItem("aegis-recap", "1"));
  await p.goto(path); await p.locator("h1").first().waitFor(); await p.waitForTimeout(1500);
  if (before) { await before(p); await p.evaluate(() => document.activeElement?.blur()); await p.waitForTimeout(700); }
  // Without the menu and the bar on top, which look the same on every page.
  const area = clip === "page" ? await p.evaluate(() => { const m = document.querySelector("main").getBoundingClientRect(), y = Math.ceil(document.querySelector(".top")?.getBoundingClientRect().bottom ?? 0); return { x: Math.ceil(m.x), y, width: innerWidth - Math.ceil(m.x), height: innerHeight - y }; }) : undefined;
  // A picture ends below a whole card or row, never in the middle of one.
  const [last, below = 20] = [end].flat(), foot = last && (await p.locator(last).first().boundingBox({ timeout: 4000 }).catch(() => { throw new Error(`${name}: no ${last} to end at`); }));
  if (foot && foot.y + foot.height + below > height) throw new Error(`${name}: needs a height of ${Math.ceil(foot.y + foot.height + below)}`);
  const whole = area ?? { x: 0, y: 0, width, height }, cut = foot ? { ...whole, height: Math.round(foot.y + foot.height + below) - whole.y } : area;
  const frame = cut ?? (clip ? await p.locator(clip).first().boundingBox() : { x: 0, y: 0, width, height });
  if (marks) found[name] = await Promise.all(marks.map(async ([what, x = 0, y = 0, dx = 0, dy = 0]) => {
    const box = await p.locator(what).first().boundingBox({ timeout: 4000 }).catch(() => { throw new Error(`${name}: nothing to mark at ${what}`); });
    const at = (v, from, size) => Math.round(Math.max(0, Math.min(100, ((v - from) / size) * 100)) * 10) / 10;
    return [at(box.x + box.width * x + dx, frame.x, frame.width), at(box.y + box.height * y + dy, frame.y, frame.height)];
  }));
  await (clip && !area ? p.locator(clip).first() : p).screenshot({ path: `${out}${name}.jpg`, type: "jpeg", quality: 82, clip: cut });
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
await shot("approve", `/incidents/${file}?tab=response`, { clip: "dialog[open], [role=dialog]", before: async (p) => { await p.getByRole("button", { name: "Review and approve" }).first().click(); await p.getByRole("dialog").getByRole("textbox").fill("The evidence supports this"); }, marks: [["dialog .diff, [role=dialog] .diff", 0, 0.5, -14], ["dialog textarea, [role=dialog] textarea", 0, 0.5, -14], ["dialog .check, [role=dialog] .check", 0, 0.5, -16], ["dialog .btn.primary, [role=dialog] .btn.primary", 0.5, 0, 0, -4]] });
await shot("incident", `/incidents/${file}`, { clip: "page", height: 1500, until: ["section.card:has(> .row h2:text-is(\"What is happening\"))", 96], marks: [[".owner", 0, 0.5, -16], [".steps", 0, 0.5, -20], ["[role=tablist]", 0, 0.5, -20], [".replay"], ["section.card:has(> .row h2:text-is(\"What is happening\"))"], ["h2:text-is(\"Response plan\")", 0, 0.5, -20], ["section.card:has(> .row h2:text-is(\"Investigation\"))"]] });
await shot("evidence", `/incidents/${file}?tab=evidence`, { clip: "page", height: 1100, until: "section.card.c5" });
await approveAll(file);
await shot("resolved", `/incidents/${file}`, { clip: "section.card:has(h2:text-is(\"Why this is resolved\"))", height: 1600 });
});
let noor = (await get("/incidents?size=50")).items.find((i) => i.incident_type === "ransomware")?.id;
await part(["range", "replay", "overview-alarm", "overview", "report", "response", "analyst"], async () => {
await reset();
const ransom = await start("LAB-06"); noor = ransom.incidents[0].id;
await shot("range", `/lab?run=${ransom.id}`, { width: 1300, height: 840, before: at(0.6), marks: [["[role=tablist]", 0, 0, 24, -6], [".r-ops .scens", 0, 0.5], ["[aria-label=\"Protection mode\"]"], [".launch"], [".stage", 0.52, 0.2], [".r-dock"], [".r-console"], [".r-head .btn:has-text(\"Reset lab\")"]] });
// The same moment without the panels around it, for the first page.
await shot("cover", `/lab?run=${ransom.id}`, { width: 1056, height: 1400, before: async (p) => { await p.addStyleTag({ content: ".range .stage { height: 520px !important; border: 0 !important }" }); await at(0.6)(p); }, clip: ".range .stage" });
await shot("replay", `/incidents/${noor}`, { height: 1100, before: at(0.35), clip: ".replay" });
await shot("overview-alarm", "/overview", { width: 1440, height: 1300, until: ".kpi" });
await shot("response", "/response", { clip: "page", height: 1300, until: "article.card >> nth=1" });
await shot("analyst", `/analyst?incident=${noor}`, { clip: "page", height: 1000, before: async (p) => { await p.getByRole("button", { name: "Explain this incident" }).click(); await p.locator(".cite").first().waitFor(); } });
await approveAll(noor);
await shot("overview", "/overview", { width: 1440, height: 1300, until: ".kpi", before: async (p) => { await p.locator("button.tag", { hasText: "Document store" }).click(); }, marks: [["[aria-label=\"Workspace\"]"], [".find"], ["[aria-label=\"Open the interactive guide\"]", 0.5, 1, 0, 8], [".c-say", 0, 0, -8, -10], [".stage", 0.5, 0.78], [".c-side"], [".machine"], [".kpi"]] });
await shot("report", `/reports/${noor}`, { clip: "page", height: 1300, until: "section.card >> nth=1" });
});
await part(["build"], async () => {
await reset();
const drill = await get("/lab/drills"), slow = drill.presets.find((x) => x.name === "Low and slow");
const made = await post("/lab/drills/custom", { steps: slow.steps, mode: "rule_only", seed: 1 });
await until(async () => (await get(`/lab/runs/${made.id}`)).report, "custom attack");
await shot("build", `/lab?view=build&run=${made.id}`, { width: 1300, height: 860, before: at(1), marks: [[".presets"], [".chain", 0, 0, 0, 12], [".chain .outcome.no, .chain .outcome", 0, 0.5, -12], [".verdict", 1, 0.5], [".launch"]] });
});
await part(["mystery"], async () => {
await reset();
const quiet = await post("/lab/drills/mystery");
await until(async () => (await get(`/lab/drills/${quiet.id}`)).status === "solving", "mystery");
await shot("mystery", `/lab?view=mystery&case=${quiet.id}`, { width: 1200, height: 1330, until: [".caselog li >> nth=7", 0], marks: [[".casefile .filters"], [".caselog li .btn.icon", 0.5, 0], [".sheet"], [".sheet button:has-text(\"hint\")", 0, 0.5, -14], [".sheet .btn.primary", 0, 0.5, -14]] });
await post(`/lab/drills/${quiet.id}/answer`, {});
await until(async () => (await get(`/lab/drills/${quiet.id}`)).status === "completed", "mystery end");
await reset();
});
await shot("hijack", "/lab?view=hijack", { height: 1500, until: ".layers", before: async (p) => { await p.getByRole("button", { name: "Send it to the AI" }).click(); await p.waitForTimeout(4000); }, marks: [[".ticket"], [".layer >> nth=0"], [".layer >> nth=1"], [".layer >> nth=2"]] });
await Promise.all([shot("incidents", "/incidents", { clip: "page", height: 1000, until: ["tbody tr >> nth=4", 0] }), shot("hunt", "/hunt?q=outcome%3Afailure", { clip: "page", height: 1000, until: ".facets section >> nth=3", marks: [[".hunt form >> nth=0", 0, 0.5, -20], [".hunt form >> nth=1", 0, 0.5, -20], [".hunt a:has-text(\"Make it a rule\")", 1, 0.5, 12], [".facets", 0, 0, -12, 10], [".bars.tall", 0.5, 0]] }), shot("coverage", "/coverage", { clip: "page", height: 1000, until: [".matrix section", -235] }), shot("rules", "/rules", { clip: "page", height: 1000, until: ".rulecard >> nth=3" })]);
await Promise.all([shot("playbooks", "/playbooks", { clip: "article section.card", height: 1100 }), shot("assets", "/assets", { clip: "page", height: 1000, until: "section.card" }), shot("relationships", `/relationships?incident=${noor}`, { clip: "page", height: 1000, until: ".graph" })]);
await part(["evaluation"], async () => { // a number appears there only after a real run
  if (!(await get("/evaluations")).latest.detection) { await post("/evaluations", { kind: "detection" }); await until(async () => (await get("/evaluations")).latest.detection?.status === "completed", "benchmark"); }
});
await Promise.all([shot("evaluation", "/evaluation", { clip: "page", height: 1100, until: "section.card.c12" }), shot("audit", "/audit", { clip: "page", height: 1000, until: ["tbody tr >> nth=5", 0] }), shot("settings", "/settings", { clip: "page", height: 1400, until: "section.card >> nth=1" })]);
await shot("wall", "/wall", { width: 1300, height: 760, before: (p) => p.waitForTimeout(3000), marks: [["[aria-label=\"View\"]", 1, 0.5, 14], [".w-left", 0, 0.5, 6], [".w-dial", 0.5, 0, 0, 30], [".w-right", 0, 0, -4, 14], [".w-pulse", 0.5, 0, 0, 14]] });
await shot("rule", "/rules?new=outcome%3Afailure", { clip: "dialog[open], [role=dialog]", height: 1100, before: async (p) => { const d = p.getByRole("dialog"); await d.getByLabel("Name").fill("Many refused sign-ins"); await d.getByRole("button", { name: /test/i }).first().click(); await p.waitForTimeout(1500); } });
await part(["team", "policies", "simulator"], async () => { const [boss, seat] = await signIn("admin"), { csrf_token: key } = await (await seat.request.get("/api/v1/me")).json(); await seat.request.post("/api/v1/me/guide", { headers: { "X-CSRF-Token": key } }); const state = await boss.storageState(); await shot("team", "/team", { state, clip: "page", height: 1000, until: "main .grid" }); await shot("policies", "/policies", { state, clip: "section.card:has(h2:text-is(\"Active policy\"))", height: 1600 }); await shot("simulator", "/policies", { state, clip: "section.card:has(h2:text-is(\"Policy simulator\"))", height: 1600, before: async (p) => { await p.getByRole("button", { name: "Simulate" }).click(); await p.waitForTimeout(800); } }); });

// A real file on this machine: changed, caught, approved and put back by the real sensor.
await part(["connect", "steps", "caught", "tried"], async () => {
await post("/me/workspace", { workspace_id: "ws-live" });
const folder = realpathSync(mkdtempSync(join(tmpdir(), "aegis-test-"))), note = join(folder, "notes.txt"), tidy = async () => { for (const c of (await get("/systems")).computers.filter((x) => x.name === "My laptop" && x.state !== "revoked")) await post(`/computers/${c.id}/disconnect`); };
await tidy();
await shot("connect", "/systems", { clip: "dialog[open], [role=dialog]", before: async (p) => { await p.getByRole("button", { name: "Connect a computer" }).first().click(); const d = p.getByRole("dialog"); await d.getByLabel("Name").fill("My laptop"); await d.getByRole("button", { name: "Create the command" }).click(); await d.getByText("Windows", { exact: true }).click(); await d.getByLabel("Folder to protect").fill("C:\\aegis-test"); }, marks: [["[aria-label=\"Operating system\"]", 0, 0.5, -14], ["dialog .field input, [role=dialog] .field input", 0, 0.5, -14], ["dialog .check, [role=dialog] .check", 0, 0, -16, 12], ["dialog .cmd, [role=dialog] .cmd", 0, 0.5, -14]] });
await tidy();
writeFileSync(note, "The door code is 4821\n"); writeFileSync(join(folder, "plan.txt"), "Buy milk\n");
const pc = await post("/computers", { name: "My laptop" });
const sensor = spawn("python3", [new URL("../../sensor/aegis_sensor.py", import.meta.url).pathname, "--server", baseURL, "--enroll", pc.code, "--watch", folder, "--allow-restore", "--state", mkdtempSync(join(tmpdir(), "sensor-")), "--interval", "1"], { stdio: "ignore" });
try {
  const me = async () => (await get("/systems")).computers.find((c) => c.id === pc.id);
  await until(async () => (await me())?.counts.files === 2, "files");
  await shot("steps", "/systems", { clip: "page", height: 1400, until: ".firststeps", marks: [["button:has-text(\"Connect a computer\")"], [".stage", 0.3, 0.3], [".firststeps"], ["article[aria-label=\"My laptop\"]"]] });
  await post(`/computers/${pc.id}/approve`, { reason: "My own files" }); await page.waitForTimeout(3000);
  writeFileSync(note, "The door code is 0000\n");
  await until(async () => (await me())?.counts.changed === 1, "change");
  const found = await until(async () => (await get("/incidents")).items.find((i) => i.title === "Approved files changed on My laptop" && i.status === "AWAITING_APPROVAL"), "incident");
  await shot("caught", `/incidents/${found.id}`, { clip: "page", height: 1100, until: ".replay" });
  await approveAll(found.id);
  await until(async () => (await incident(found.id)).status === "RESOLVED", "resolved");
  await shot("tried", "/systems", { clip: "page", height: 1000 });
  await post(`/computers/${pc.id}/disconnect`);
} finally { sensor.kill(); await post("/me/workspace", { workspace_id: "ws-lab" }); }
});
writeFileSync(spots, `{\n${Object.keys(found).sort().map((k) => `  ${JSON.stringify(k)}: ${JSON.stringify(found[k])}`).join(",\n")}\n}\n`);
await browser.close();
