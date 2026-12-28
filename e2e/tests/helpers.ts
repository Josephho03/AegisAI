import { expect, type APIRequestContext, type Page } from "@playwright/test";
import { createHmac } from "node:crypto";
import { password } from "../env.mjs";

type Role = "viewer" | "analyst" | "responder" | "admin";
const sessions = new Map<Role, Awaited<ReturnType<ReturnType<Page["context"]>["cookies"]>>>();

/** Signs in through the form once per role, then reuses the session: sign-in is rate limited. */
export async function signIn(page: Page, role: Role) {
  const saved = sessions.get(role);
  if (saved) {
    await page.context().addCookies(saved);
    await call(page.request, "/me/workspace", { workspace_id: "ws-lab" });
    await page.goto("/overview");
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
    return;
  }
  await page.goto("/login");
  await page.getByRole("button", { name: role, exact: true }).click();
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/overview/);
  await call(page.request, "/me/guide", {}); // these tests start after the first-login guide
  await call(page.request, "/me/workspace", { workspace_id: "ws-lab" });
  await page.goto("/overview");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  sessions.set(role, await page.context().cookies());
}

export async function get<T = any>(request: APIRequestContext, path: string): Promise<T> {
  const r = await request.get(`/api/v1${path}`);
  expect(r.ok(), `${path}: ${r.status()}`).toBeTruthy();
  return r.json();
}

/** A direct API call with a valid session and CSRF token, bypassing the UI. */
export async function call(request: APIRequestContext, path: string, data: unknown) {
  const { csrf_token } = await get(request, "/me");
  return request.post(`/api/v1${path}`, { data, headers: { "X-CSRF-Token": csrf_token } });
}

export const lab = async (page: Page) => (await get(page.request, "/lab/scenarios")).state;

export async function resetLab(page: Page) {
  await page.goto("/lab");
  await page.getByRole("button", { name: "Reset lab" }).first().click(); // a second one appears beside an attack that is not ready
  await page.getByRole("dialog").getByRole("button", { name: "Reset lab" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

/** Holds the launch button like a person would, then skips the replay to its end. */
export async function launch(page: Page, scenario: string, incidents = 1) {
  const button = page.getByRole("button", { name: `Launch ${scenario}` });
  await expect(button).toBeEnabled();
  await button.hover();
  await page.mouse.down();
  await expect(page).toHaveURL(/run=/);
  await page.mouse.up();
  await expect(async () => {
    await page.getByLabel("Position in the recording").press("End", { timeout: 1000 });
    await expect(page.getByRole("link", { name: "Open the incident" })).toHaveCount(incidents, { timeout: 500 });
  }).toPass();
}

/** The code an authenticator app would show (RFC 6238). */
export function code(key: string, at = Date.now()) {
  const bits = [...key.replace(/[\s=]/g, "")].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)))).update(counter).digest(), o = mac[19]! & 15;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Runs a scenario from the lab page and opens its incident. Returns the incident id. */
export async function run(page: Page, scenario: string, options: { mode?: string; fail?: boolean } = {}) {
  await page.goto("/lab");
  await page.locator("button.scen", { hasText: scenario }).click();
  await page.getByRole("button", { name: options.mode ?? "AI-assisted", exact: true }).click();
  if (options.fail) await page.getByRole("checkbox").check();
  await launch(page, scenario);
  await page.getByRole("link", { name: "Open the incident" }).first().click();
  await expect(page).toHaveURL(/incidents\/inc_/);
  await expect(page.getByLabel("Lifecycle")).toBeVisible(); // the address changes before the lab page, which also has approve buttons, is gone
  return page.url().split("/incidents/")[1]!.split("?")[0]!;
}

export async function approve(page: Page, title: string) {
  const card = page.getByRole("article", { name: title });
  await card.getByRole("button", { name: "Review and approve" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox").fill("The evidence supports this exact action");
  await dialog.getByRole("button", { name: "Approve and run" }).click();
  await expect(dialog).toBeHidden();
  return card;
}

export const resolved = (page: Page) => expect(page.getByRole("heading", { name: "Why this is resolved" })).toBeVisible();
