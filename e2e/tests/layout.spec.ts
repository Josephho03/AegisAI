import { expect, test } from "@playwright/test";
import { call, get, signIn } from "./helpers";

const PAGES = ["overview", "incidents", "assets", "assets/asset-documents", "relationships", "analyst", "response", "playbooks", "policies", "lab", "lab?view=build", "lab?view=mystery", "lab?view=hijack", "evaluation", "reports", "audit", "settings", "hunt?q=type:auth", "rules", "rules?tab=watchlist", "coverage", "team", "wall", "wall?view=attacks"];

for (const [name, width, height, reduced] of [["desktop", 1440, 900, false], ["tablet", 1024, 768, false], ["phone, reduced motion", 390, 844, true]] as const) {
  test(`every page renders without errors or sideways scrolling: ${name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width, height }, reducedMotion: reduced ? "reduce" : "no-preference" });
    const page = await context.newPage(), problems: string[] = [];
    await signIn(page, "admin");
    page.on("console", (m) => { if (m.type() === "error") problems.push(`${page.url()}: ${m.text()}`); });
    page.on("pageerror", (e) => problems.push(`${page.url()}: ${e.message}`));
    const incident = (await get(page.request, "/incidents?size=1")).items[0];
    for (const path of [...PAGES, ...(incident ? [`incidents/${incident.id}`, `incidents/${incident.id}?tab=evidence`, `reports/${incident.id}`] : [])]) {
      await page.goto(`/${path}`);
      await expect(page.locator("h1")).toBeVisible();
      await page.waitForLoadState("load");
      await expect(page.locator(".skel")).toHaveCount(0);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (over > 0) problems.push(`${path}: ${over}px too wide`);
    }
    await call(page.request, "/me/workspace", { workspace_id: "ws-live" });
    for (const path of ["overview", "systems", "incidents", "assets", "policies", "playbooks", "lab", "evaluation", "settings", "hunt", "rules", "coverage", "wall"]) {
      await page.goto(`/${path}`);
      await expect(page.locator("h1")).toBeVisible();
      await expect(page.locator(".skel")).toHaveCount(0);
      const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (over > 0) problems.push(`live ${path}: ${over}px too wide`);
    }
    await call(page.request, "/me/workspace", { workspace_id: "ws-lab" });
    await page.goto("/settings");
    await page.getByRole("button", { name: "Play the guide" }).click();
    const guide = page.getByRole("dialog", { name: "Interactive guide" });
    for (const name of ["Notice", "Explain", "Stop the hijack", "Decide", "Prove", "Ask", "Lab and real"]) {
      await guide.getByRole("button", { name, exact: true }).click();
      if (await guide.evaluate((d) => d.scrollWidth > d.clientWidth)) problems.push(`guide ${name} is too wide`);
    }
    await page.keyboard.press("Escape");
    await expect(guide).toBeHidden();
    if (reduced) {
      const slow = await page.evaluate(() => [...document.querySelectorAll("*")].filter((e) => parseFloat(getComputedStyle(e).animationDuration) > 0.01).length);
      expect(slow).toBe(0);
      await page.getByRole("button", { name: /menu/i }).first().click();
      await page.getByRole("link", { name: "Assets" }).click();
      await expect(page.getByRole("heading", { name: "Assets" })).toBeVisible();
    }
    expect(problems).toEqual([]);
    await context.close();
  });
}

test("the user manual opens from Settings", async ({ page }) => {
  await signIn(page, "viewer");
  await page.goto("/settings");
  const link = page.getByRole("link", { name: "Open the user manual" });
  const file = await page.request.get((await link.getAttribute("href"))!);
  expect(file.headers()["content-type"]).toContain("application/pdf");
  expect((await file.body()).subarray(0, 5).toString()).toBe("%PDF-");
});
