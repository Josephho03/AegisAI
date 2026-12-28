import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test } from "vitest";
import { action, server, session, show } from "./helpers";
import { Analyst, Prose } from "../src/pages/Analyst";
import { Incidents } from "../src/pages/Incidents";
import { IncidentPage } from "../src/pages/Incident";
import { Response as ResponsePage } from "../src/pages/Response";

beforeEach(() => { session.permissions = ["read", "investigate", "respond"]; });
afterEach(cleanup);

const incident = {
  id: "inc_1", ref: "INC-0007", title: "Portal configuration drifted", impact: "Debug mode is on", severity: "high", severity_reason: "Critical asset", status: "VERIFYING",
  status_reason: "Lab change made. Running independent checks", mode: "ai_assisted", source_type: "lab", next_step: "Wait for independent checks", created_at: "2026-01-01T10:00:01Z", first_event_at: "2026-01-01T10:00:00Z",
  contained_at: null, resolved_at: null, assets: [], identities: [], transitions: [], incident_type: "config_drift", notes: [], checks: [], plans: [], playbook: [], finding: null, run: null,
};

test("an incident being verified is not shown as resolved", async () => {
  server({ "GET /incidents/inc_1": incident, "GET /incidents/inc_1/evidence": { events: [], detections: [] } });
  show(<IncidentPage />, "/incidents/inc_1", "/incidents/:id");
  expect(await screen.findByText("Not verified yet")).toBeTruthy();
  expect(screen.queryByText("Why this is resolved")).toBeNull();
  const steps = screen.getByLabelText("Lifecycle");
  expect(steps.querySelector('[aria-current="step"]')?.textContent).toBe("Verifying");
  expect([...steps.children].at(-1)!.className).toBe("");
});

test("an unknown tab in the address opens the overview", async () => {
  server({ "GET /incidents/inc_1": incident, "GET /incidents/inc_1/evidence": { events: [], detections: [] } });
  show(<IncidentPage />, "/incidents/inc_1?tab=nothing", "/incidents/:id");
  expect((await screen.findByRole("tab", { name: "Overview" })).getAttribute("aria-selected")).toBe("true");
});

test("an expired plan offers a fresh one instead of an approval that must fail", async () => {
  const plan = { id: "plan_1", origin: "runbook", policy_version: 1, status: "open", expired: true, created_at: "2026-01-01T10:00:00Z", expires_at: "2026-01-01T10:30:00Z", actions: [action()] };
  const calls = server({ "GET /incidents/inc_1": { ...incident, status: "AWAITING_APPROVAL", playbook: [{}], plans: [plan] }, "GET /incidents/inc_1/evidence": { events: [], detections: [] }, "POST /incidents/inc_1/plans": plan });
  show(<IncidentPage />, "/incidents/inc_1", "/incidents/:id");
  const fresh = await screen.findByRole("button", { name: "Make a fresh plan" });
  expect(screen.queryByRole("button", { name: "Review and approve" })).toBeNull();
  await userEvent.click(fresh);
  expect(calls.find((c) => c.method === "POST")).toMatchObject({ url: "/incidents/inc_1/plans", body: { source: "runbook" } });
});

test("stages that never happened are marked as skipped", async () => {
  const transitions = ["TRIAGED", "INVESTIGATING", "PLAN_READY", "VERIFYING", "RESOLVED"].map((to_status, id) => ({ id, to_status, reason: "", actor: "verifier", at: "2026-01-01T10:00:02Z" }));
  server({ "GET /incidents/inc_1": { ...incident, status: "RESOLVED", transitions }, "GET /incidents/inc_1/evidence": { events: [], detections: [] } });
  show(<IncidentPage />, "/incidents/inc_1", "/incidents/:id");
  const steps = [...(await screen.findByLabelText("Lifecycle")).children].map((s) => [s.textContent, s.className]);
  expect(steps).toContainEqual(["Approval (skipped)", ""]);
  expect(steps).toContainEqual(["Executing (skipped)", ""]);
  expect(steps).toContainEqual(["Resolved", "done"]);
});

test("a rolled-back incident says it is still unresolved", async () => {
  server({ "GET /incidents/inc_1": { ...incident, status: "ROLLED_BACK" }, "GET /incidents/inc_1/evidence": { events: [], detections: [] } });
  show(<IncidentPage />, "/incidents/inc_1", "/incidents/:id");
  expect(await screen.findByText(/Rolled back, still unresolved/)).toBeTruthy();
});

test("a failed request shows its message and can be retried", async () => {
  server({ "GET /incidents": new Response(JSON.stringify({ error: { code: "db", message: "Database is unavailable" } }), { status: 503 }) });
  show(<Incidents />);
  expect(await screen.findByText(/Database is unavailable/)).toBeTruthy();
  server({ "GET /incidents": { items: [], total: 0, page: 1, size: 20 } });
  await userEvent.click(screen.getByRole("button", { name: /try again|retry/i }));
  expect(await screen.findByText(/No incidents/)).toBeTruthy();
});

test("the response queue has a useful empty state", async () => {
  server({ "GET /response/actions": { items: [], total: 0, counts: { awaiting: 0 } } });
  show(<ResponsePage />);
  expect(await screen.findByText("No actions are waiting for a decision")).toBeTruthy();
  expect(screen.getByRole("link", { name: "attack range" })).toBeTruthy();
});

test("model text can never become markup", () => {
  const { container } = show(<Prose text={'**Bold** <img src=x onerror="alert(1)">\n- [link](javascript:alert(1))'} />);
  expect(container.querySelector("img, a, script")).toBeNull();
  expect(container.querySelector("b")?.textContent).toBe("Bold");
  expect(container.textContent).toContain("<img src=x");
});

test("an offline answer is labelled and links its sources", async () => {
  server({ "GET /incidents": { items: [], total: 0 }, "GET /settings/status": { ai: { available: false, model: "none", provider: "offline", detail: "No model" } },
    "POST /analyst/query": { answer: "Compare the hash.", citations: [{ id: "RB-02@1#verify", kind: "runbook", label: "RB-02 Verify" }], limitations: "Retrieved text only.", provider: "offline", model: "none", fallback: true, error: "", dropped_citations: 0, at: "2026-01-01T10:00:00Z" } });
  show(<Analyst />);
  await userEvent.type(screen.getByLabelText("Your question"), "How is recovery verified?{enter}");
  expect(await screen.findByText(/Offline retrieval/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "[1] RB-02 Verify" }).getAttribute("href")).toBe("/playbooks#RB-02");
});
