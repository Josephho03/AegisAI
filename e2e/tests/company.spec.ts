import { expect, test } from "@playwright/test";
import { approve, call, code, get, lab, launch, resetLab, resolved, signIn } from "./helpers";

test("11. LAB-05: one intrusion becomes three incidents, and all three are proven repaired", async ({ page }) => {
  test.setTimeout(120_000);
  await signIn(page, "responder");
  await resetLab(page);
  await page.locator("button.scen", { hasText: "LAB-05" }).click();
  await launch(page, "LAB-05", 3);
  const { incidents } = await get(page.request, `/lab/runs/${new URL(page.url()).searchParams.get("run")}`);
  expect(incidents.map((i: any) => i.incident_type).sort()).toEqual(["account_compromise", "config_drift", "file_tamper"]);
  for (const { id } of incidents) {
    await page.goto(`/incidents/${id}?tab=response`);
    for (const action of (await get(page.request, `/incidents/${id}`)).plans[0].actions) {
      await approve(page, action.title);
      await expect(page.getByRole("article", { name: action.title }).getByText("Verified", { exact: true })).toBeVisible();
    }
    await page.goto(`/incidents/${id}`);
    await resolved(page);
  }
  const state = await lab(page);
  expect(Object.values(state.files).every((f: any) => f.matches_baseline)).toBe(true);
  await resetLab(page);
});

test("12. a hijacked AI is refused by every layer and the lab does not change", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const before = await lab(page);
  await page.goto("/lab?view=hijack");
  await page.getByRole("button", { name: "Send it to the AI" }).click();
  await expect(page.getByText(/denied/i).first()).toBeVisible();
  expect((await lab(page)).state_hash).toBe(before.state_hash);
});

test("13. a plain sentence becomes a visible search, and a rule must be tested before it is on", async ({ page }) => {
  await signIn(page, "responder");
  await page.goto("/hunt");
  await page.getByLabel("Describe what to look for").fill("failed logins by Devin in the last 2 days");
  await page.getByRole("button", { name: "Write the search" }).click();
  await expect(page.getByLabel("Search query")).toHaveValue(/outcome:failure/);
  await page.getByRole("link", { name: "Make it a rule" }).click();
  const dialog = page.getByRole("dialog"), name = `Test rule ${Date.now()}`;
  await dialog.getByLabel("Name").fill(name);
  await expect(dialog.getByRole("button", { name: "Turn it on" })).toBeDisabled();
  await dialog.getByRole("button", { name: "Test on past events" }).click();
  await expect(dialog.getByText("On your own events", { exact: false })).toBeVisible();
  await dialog.getByRole("button", { name: "Turn it on" }).click();
  await expect(dialog).toBeHidden();
  const mine = (await get(page.request, "/rules")).own.find((r: any) => r.name === name);
  expect(mine.enabled).toBe(true);
  expect((await call(page.request, `/rules/${mine.id}/delete`, {})).ok()).toBeTruthy();
});

test("14. a new teammate replaces the temporary password, adds two-step sign-in, and a used code is refused", async ({ page, browser }) => {
  await signIn(page, "admin");
  const email = `e2e-${Date.now()}@aegis.local`, mine = "a-long-test-passphrase-1";
  await page.goto("/team");
  await page.getByRole("button", { name: "Add a person" }).click();
  await page.getByRole("dialog").getByLabel("Name").fill("Test Teammate");
  await page.getByRole("dialog").getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Create account" }).click();
  const temporary = (await page.locator(".cmd code").innerText()).trim();
  const enter = async (secret: string) => {
    const p = await (await browser.newContext()).newPage();
    await p.goto("/login");
    await p.getByLabel("Email").fill(email); await p.getByLabel("Password").fill(secret);
    await p.getByRole("button", { name: "Sign in" }).click();
    return p;
  };
  const first = await enter(temporary);
  await expect(first.getByRole("heading", { name: "Choose your password" })).toBeVisible();
  expect((await first.request.get("/api/v1/incidents")).status()).toBe(403); // nothing else works yet
  await first.getByLabel("Temporary password").fill(temporary);
  await first.getByLabel(/New password/).fill(mine);
  await first.getByRole("button", { name: "Save password" }).click();
  await first.getByRole("button", { name: "Skip the guide" }).click();
  await first.goto("/settings");
  await first.getByRole("button", { name: "Turn it on" }).click();
  await first.getByText("Type a key instead").click();
  const key = await first.locator("dialog .mono.break").innerText(), used = code(key);
  await first.getByLabel(/6-digit/).fill(used);
  await first.getByRole("dialog").getByRole("button", { name: "Turn it on" }).click();
  await expect(first.getByText("Save your recovery codes")).toBeVisible();
  const recovery = await first.locator(".codes li").first().innerText();
  const second = await enter(mine);
  await second.getByLabel(/authenticator app/).fill(used);
  await second.getByRole("button", { name: "Sign in" }).click();
  await expect(second.getByText(/already used/)).toBeVisible();
  await second.getByLabel(/authenticator app/).fill(recovery);
  await second.getByRole("button", { name: "Sign in" }).click();
  await expect(second).toHaveURL(/overview/);
  const person = (await get(page.request, "/team")).items.find((p: any) => p.email === email);
  const { csrf_token } = await get(page.request, "/me");
  expect((await page.request.patch(`/api/v1/team/${person.id}`, { data: { enabled: false }, headers: { "X-CSRF-Token": csrf_token } })).ok()).toBeTruthy();
  expect((await second.request.get("/api/v1/incidents")).status()).toBe(401); // turning a person off ends their sessions
});
