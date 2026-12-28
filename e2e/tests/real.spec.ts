import { expect, test } from "@playwright/test";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { baseURL, password } from "../env.mjs";
import { approve, call, resolved } from "./helpers";

const sensor = new URL("../../sensor/aegis_sensor.py", import.meta.url).pathname;

test("10. first sign-in opens the guide once, and a real changed file is repaired after approval", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Email").fill("admin@aegis.local");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/overview/);
  const guide = page.getByRole("dialog", { name: "Interactive guide" });
  const seen = (await (await page.request.get("/api/v1/me")).json()).guide_seen;
  if (!seen) { await expect(guide).toBeVisible(); await guide.getByRole("button", { name: "Skip the guide" }).click(); await expect.poll(async () => (await (await page.request.get("/api/v1/me")).json()).guide_seen).toBe(true); }
  await page.reload();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(guide).toHaveCount(0);

  await page.getByRole("button", { name: "My systems", exact: true }).click();
  await expect(page.getByRole("heading", { name: "My systems", exact: true })).toBeVisible();
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "aegis-e2e-"))), state = mkdtempSync(join(tmpdir(), "aegis-e2e-state-")), file = join(folder, "app.conf"), name = `Test computer ${Date.now()}`;
  writeFileSync(file, "require_mfa: true\n");
  await page.getByRole("button", { name: "Connect a computer" }).first().click();
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Create the command" }).click();
  const code = /--enroll (\S+)/.exec((await page.locator(".cmd code").textContent())!)![1]!;
  const running = spawn("python3", [sensor, "--server", baseURL, "--enroll", code, "--watch", folder, "--allow-restore", "--state", state, "--interval", "1"], { stdio: "ignore" });
  try {
    await page.getByRole("button", { name: "Continue" }).click();
    const card = page.getByRole("article", { name });
    await card.getByRole("button", { name: "Approve all files" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Approve", exact: true }).click();
    await expect(card.getByText("1 as approved")).toBeVisible();
    await page.waitForTimeout(3000); // the sensor saves its copy on the next report
    writeFileSync(file, "require_mfa: false\n");
    await expect(card.getByText("1 changed")).toBeVisible();
    await page.goto("/incidents");
    await page.getByRole("link", { name: `Approved files changed on ${name}` }).click();
    await expect(page.getByRole("button", { name: "Review and approve" })).toBeEnabled();
    expect(readFileSync(file, "utf8")).toBe("require_mfa: false\n");
    await approve(page, "Restore approved file");
    await resolved(page);
    expect(readFileSync(file, "utf8")).toBe("require_mfa: true\n");
    await page.goto("/systems");
    await expect(page.getByRole("region", { name: `Set up ${name}` }).getByText("It caught a change and put it back")).toBeVisible();
    await card.getByRole("button", { name: "Disconnect" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Disconnect" }).click();
    await expect(card).toHaveCount(0); // out of the way, but not gone
    await page.getByRole("button", { name: /^Show \d+ disconnected/ }).click();
    await expect(card.getByText("Disconnected")).toBeVisible();
  } finally { running.kill(); }
  await call(page.request, "/me/workspace", { workspace_id: "ws-lab" });
});
