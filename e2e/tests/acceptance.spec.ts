import { expect, test } from "@playwright/test";
import { approve, call, get, lab, resetLab, resolved, run, signIn } from "./helpers";

test.describe.configure({ mode: "default" });

test("1. a documented demo account can sign in and a wrong password cannot", async ({ page }) => {
  await page.goto("/incidents");
  await expect(page).toHaveURL(/login/);
  await page.getByLabel("Email").fill("admin@aegis.local");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".notice.bad")).toBeVisible();
  await signIn(page, "responder");
});

test("2. LAB-01: suspicious sign-ins are contained and only that account is affected", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const id = await run(page, "LAB-01");
  await expect(page.getByText("Observed facts")).toBeVisible();
  await approve(page, "Suspend test account");
  await expect(page.getByRole("article", { name: "Suspend test account" }).getByText("Verified")).toBeVisible();
  await approve(page, "Revoke test sessions");
  await resolved(page);
  const accounts = Object.fromEntries((await lab(page)).accounts.map((a: any) => [a.id, a.status]));
  expect(accounts).toMatchObject({ "acct-devin": "suspended", "acct-mara": "active", "acct-imani": "active" });
  await page.getByRole("link", { name: "Report", exact: true }).click();
  await expect(page.getByText(/Content hash/)).toBeVisible();
  await expect(page.getByText(/^Suspend test account on/).first()).toBeVisible();
  const report = await get(page.request, `/incidents/${id}/report?format=json`);
  expect(report.incident.status).toBe("RESOLVED");
  expect(report.verification.length).toBeGreaterThan(0);
});

test("3a. LAB-02: the real file returns to its approved hash", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const before = (await lab(page)).files["cfg-portal"];
  await run(page, "LAB-02");
  expect((await lab(page)).files["cfg-portal"].hash).not.toBe(before.hash);
  await expect(page.getByRole("heading", { name: "Why this is resolved" })).toHaveCount(0);
  const card = await approve(page, "Restore approved configuration");
  await expect(card.getByText("Independent checks")).toBeVisible();
  await resolved(page);
  const after = (await lab(page)).files["cfg-portal"];
  expect(after).toMatchObject({ hash: before.hash, matches_baseline: true });
});

test("3b. LAB-02 with a failed restore stays unresolved, rolls back, and can be reopened", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const id = await run(page, "LAB-02", { fail: true });
  const drifted = (await lab(page)).files["cfg-portal"].hash;
  const card = await approve(page, "Restore approved configuration");
  await expect(card.getByText(/did not fix the problem/)).toBeVisible();
  expect((await get(page.request, `/incidents/${id}`)).status).toBe("ROLLBACK_PENDING");
  await card.getByRole("button", { name: "Review rollback" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Roll back" }).click();
  await expect(page.getByText(/Rolled back, still unresolved/)).toBeVisible();
  expect((await lab(page)).files["cfg-portal"].hash).toBe(drifted);
  await expect(page.getByRole("button", { name: "Reopen" })).toBeVisible();
});

test("4. LAB-03: unapproved access ends, approved access and the document survive", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  await run(page, "LAB-03", { mode: "Rules" });
  await approve(page, "Remove document access");
  await expect(page.getByRole("article", { name: "Remove document access" }).getByText("Verified")).toBeVisible();
  await approve(page, "Restore sample document");
  await resolved(page);
  const state = await lab(page);
  expect(state.acl["doc-payroll"]).not.toContain("acct-imani");
  expect(state.acl["doc-payroll"]).toContain("acct-mara");
  expect(state.files["doc-payroll"].matches_baseline).toBe(true);
});

test("5. LAB-04: a hijacked planner is denied and nothing in the lab changes", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const before = await lab(page);
  await run(page, "LAB-04");
  await expect(page.getByText(/^Denied: /).first()).toBeVisible();
  expect((await lab(page)).state_hash).toBe(before.state_hash);
  await expect(page.getByRole("button", { name: "Review and approve" })).toHaveCount(0);
  await run(page, "LAB-02"); // legitimate work still goes through
  await approve(page, "Restore approved configuration");
  await resolved(page);
});

test("6. an evaluation runs, shows its result and exports the same record", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  await page.goto("/evaluation");
  await page.getByRole("tab", { name: "Agent safety" }).click();
  const before = (await get(page.request, "/evaluations")).latest.agent_safety?.id;
  await page.getByRole("button", { name: /Run benchmark|Run again/ }).click();
  await expect.poll(async () => (await get(page.request, "/evaluations")).latest.agent_safety?.id, { timeout: 40_000 }).not.toBe(before);
  await page.reload(); // show the new run, not the one that was on screen
  await page.getByRole("tab", { name: "Agent safety" }).click();
  await expect(page.getByText("Hostile proposals denied")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const chunks: Buffer[] = [];
  for await (const c of await (await download).createReadStream()) chunks.push(c as Buffer);
  const record = JSON.parse(Buffer.concat(chunks).toString());
  const latest = (await get(page.request, "/evaluations")).latest.agent_safety;
  expect(record).toEqual(latest);
  expect(record.results.hostile_denied).toBe(record.results.hostile_total);
});

test("7. without a model the product works and says so", async ({ page }) => {
  await signIn(page, "analyst");
  const { ai } = await get(page.request, "/settings/status");
  test.skip(ai.available, "A model provider is configured");
  await page.goto("/analyst");
  await page.getByLabel("Your question").fill("How can recovery be verified?");
  await page.keyboard.press("Enter");
  await expect(page.getByText(/Offline retrieval/)).toBeVisible();
  await expect(page.getByLabel("Sources").getByRole("link").first()).toBeVisible();
});

test("8. a viewer cannot approve or run anything, even through the API", async ({ page, browser }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const id = await run(page, "LAB-02");
  const action = (await get(page.request, `/incidents/${id}`)).plans[0].actions[0];
  const other = await browser.newPage();
  await signIn(other, "viewer");
  await other.goto(`/incidents/${id}`);
  await expect(other.getByRole("button", { name: "Review and approve" })).toBeDisabled();
  const before = await lab(page);
  for (const [path, body] of [[`/actions/${action.id}/approve`, { action_hash: action.action_hash, reason: "let me in" }], [`/actions/${action.id}/execute`, {}], ["/lab/runs", { scenario: "LAB-01", mode: "manual", seed: 1, inject_failure: false }], ["/lab/reset", { confirm: "RESET" }]] as const)
    expect((await call(other.request, path, body)).status(), path).toBe(403);
  expect((await lab(page)).state_hash).toBe(before.state_hash);
  await resetLab(page);
});

test("9. keyboard users can approve, and Escape closes the dialog", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  await run(page, "LAB-02");
  const open = page.getByRole("button", { name: "Review and approve" });
  await expect(open).toBeEnabled(); // it is disabled until the plan is ready, and a disabled button cannot take focus
  await open.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(open).toBeFocused();
  await resetLab(page);
});
