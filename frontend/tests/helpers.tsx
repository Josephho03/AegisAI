import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi } from "vitest";
import type { Action } from "../src/api/types";
import { Toasts } from "../src/components/ui";

export const session = { permissions: ["read", "investigate", "respond", "lab", "ingest"] as string[], lab: true };
vi.mock("../src/app/session", () => ({
  useMe: () => ({ user_id: "usr_1", second_factor: false, email: "responder@aegis.local", name: "Remy", role: "responder", permissions: session.permissions, workspace: { id: "ws-lab", name: "Practice lab", is_lab: session.lab }, workspaces: [] }),
  useLab: () => session.lab,
  useGuide: () => () => {},
  useCan: (p: string) => session.permissions.includes(p),
  useLive: () => ({ state: "live", last: undefined }),
}));

export type Call = { method: string; url: string; body: unknown };
/** Stubs the network only; components, routing, caching and the API client are the real ones. */
export function server(routes: Record<string, unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const url = String(input).replace("/api/v1", ""), method = init.method ?? "GET";
    calls.push({ method, url, body: init.body ? JSON.parse(String(init.body)) : undefined });
    const key = `${method} ${url.split("?")[0]}`, hit = routes[key];
    if (hit === undefined) return new Response(JSON.stringify({ error: { code: "not_found", message: `No stub for ${key}` } }), { status: 404 });
    if (hit instanceof Response) return hit.clone();
    return new Response(JSON.stringify(hit), { status: 200, headers: { "Content-Type": "application/json" } });
  });
  return calls;
}

export function show(node: ReactNode, at = "/", path = "*") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><Toasts><MemoryRouter initialEntries={[at]}><Routes><Route path={path} element={node} /></Routes></MemoryRouter></Toasts></QueryClientProvider>);
}

export const action = (extra: Partial<Action> = {}): Action => ({
  id: "act_1", plan_id: "plan_1", action_type: "LAB_RESTORE_APPROVED_CONFIG", title: "Restore approved configuration", target: "cfg-portal",
  params: { baseline_id: "base-cfg-portal-v1" }, status: "PROPOSED", action_hash: "a".repeat(64), proposed_by: "runbook", rationale: "",
  preview: { effect: "Replaces the live file.", diff: ["- debug: true", "+ debug: false"], preconditions: [], checks: [], rollback: "Restore the snapshot" },
  decision: null, approval: null, execution: null, checks: [], approved_by: [], approvals_needed: 1, ...extra,
} as unknown as Action);
