import { expect, test } from "@playwright/test";
import { approve, get, lab, resetLab, resolved, run, signIn } from "./helpers";

test("15. LAB-11: the card skimmer is removed from the payment page, and the attack counts as beaten", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  const id = await run(page, "LAB-11");
  await expect(page.getByRole("region", { name: "Replay of this incident" })).toBeVisible();
  expect((await lab(page)).files["web-checkout"].matches_baseline).toBe(false);
  await approve(page, "Restore approved page");
  await resolved(page);
  expect((await lab(page)).files["web-checkout"].matches_baseline).toBe(true);
  expect((await get(page.request, `/incidents/${id}`)).status).toBe("RESOLVED");
  await page.goto("/lab");
  await expect(page.locator("button.scen", { hasText: "LAB-11" }).getByLabel("Beaten")).toBeVisible();
});

test("16. a patient attack goes unnoticed until a rule is added for it", async ({ page }) => {
  await signIn(page, "responder");
  for (const r of (await get(page.request, "/rules")).own) await page.request.post(`/api/v1/rules/${r.id}/delete`, { headers: { "X-CSRF-Token": (await get(page.request, "/me")).csrf_token } });
  await resetLab(page);
  await page.goto("/lab?view=build");
  await page.getByRole("button", { name: "Low and slow" }).click();
  await page.getByRole("button", { name: "Rules", exact: true }).click();
  const launch = page.getByRole("button", { name: /Launch your attack/ });
  await launch.hover(); await page.mouse.down(); await expect(page).toHaveURL(/run=/); await page.mouse.up();
  await expect(async () => { // the verdict waits for the attack to be shown, so skip to its end
    await page.getByLabel("Position in the recording").press("End", { timeout: 1000 });
    await expect(page.getByText("0 of 3")).toBeVisible({ timeout: 500 });
  }).toPass();
  await page.getByRole("button", { name: "Add a rule for this and try again" }).first().click();
  await expect(async () => {
    await page.getByLabel("Position in the recording").press("End", { timeout: 1000 });
    await expect(page.getByText("1 of 3")).toBeVisible({ timeout: 500 });
  }).toPass({ timeout: 40_000 });
  await expect(page.getByText(/Caught by your rule/)).toBeVisible();
});

test("17. a mystery keeps quiet until it is answered, then shows what really happened", async ({ page }) => {
  await signIn(page, "responder");
  await resetLab(page);
  await page.goto("/lab?view=mystery");
  await page.getByRole("button", { name: "Stage a mystery" }).press("Enter"); // a hold with a pointer, one press on a keyboard
  await expect(page.getByRole("heading", { name: "The log" })).toBeVisible({ timeout: 40_000 });
  const id = /case=(run_\w+)/.exec(page.url())![1]!, open = await get(page.request, `/lab/drills/${id}`);
  expect(open.events.some((e: { hostile?: boolean }) => e.hostile)).toBe(false); // not even in the answer of the server
  expect((await get(page.request, "/overview?range=24h")).mystery).toBe(id);
  await page.getByRole("button", { name: /Get a hint/ }).click();
  await expect(page.locator(".hints li")).toHaveCount(1);
  await page.getByRole("button", { name: "Give up and show me" }).click();
  await expect(page.getByText("First hostile line")).toBeVisible();
  await expect(page.getByRole("region", { name: "Your result" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Watch how the defense handled it" })).toBeVisible({ timeout: 40_000 });
  await resetLab(page);
});

test("18. the overview plays back what was recorded, and every system can be opened from the picture", async ({ page }) => {
  await signIn(page, "responder");
  const moment = page.getByRole("slider", { name: "Moment to look at" });
  await expect(moment).toBeVisible();
  await moment.press("Home");
  await expect(page.getByRole("button", { name: "Back to now" })).toBeVisible();
  await page.getByRole("button", { name: "Play what happened" }).click();
  await expect(page.getByRole("button", { name: "Pause" })).toBeVisible();
  await page.getByRole("button", { name: "Back to now" }).click();
  await page.locator("button.tag", { hasText: "Document store" }).focus();
  await page.keyboard.press("Enter");
  const card = page.getByRole("complementary", { name: "Selected system" });
  await card.getByRole("link", { name: /Practice: ransomware/ }).click();
  await expect(page).toHaveURL(/attack=LAB-06/);
  await expect(page.getByRole("button", { name: "Launch LAB-06" })).toBeVisible();
});
