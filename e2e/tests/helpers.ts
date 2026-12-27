import { expect, type APIRequestContext, type Page } from "@playwright/test";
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
  await page.getByRole("button", { name: "Reset lab" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Reset lab" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

/** Runs a scenario from the lab page and opens its incident. Returns the incident id. */
export async function run(page: Page, scenario: string, options: { mode?: string; fail?: boolean } = {}) {
  await page.goto("/lab");
  await page.locator("button.scen", { hasText: scenario }).click();
  await page.getByRole("button", { name: options.mode ?? "AI-assisted", exact: true }).click();
  if (options.fail) await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: `Run ${scenario}` }).click();
  await expect(page).toHaveURL(/run=/);
  await page.getByRole("link", { name: /Review the response|Open the incident/ }).click();
  await expect(page).toHaveURL(/incidents\/inc_/);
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
