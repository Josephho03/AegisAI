import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, beforeEach, expect, test, vi } from "vitest";
import { server, session, show } from "./helpers";
import { Guide } from "../src/components/Guide";
import { IncidentPage } from "../src/pages/Incident";
import { Systems } from "../src/pages/Systems";

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
beforeEach(() => { session.permissions = ["read", "investigate", "respond"]; session.lab = false; });
afterEach(() => { cleanup(); session.lab = true; });

test("the guide asks for real choices and can be left at any time", async () => {
  const close = vi.fn(), click = (name: string) => userEvent.click(screen.getByRole("button", { name }));
  show(<Guide onClose={close} />);
  await click("Next");
  expect(screen.queryByRole("button", { name: "Next" })).toBeNull(); // not until the changed line is found
  await click("debug: false");
  expect(screen.queryByText(/That is the one/)).toBeNull();
  await click("require_mfa: false");
  expect(screen.getByText(/That is the one/)).toBeTruthy();
  await click("Stop the hijack");
  await click("Let the AI suspend Mara");
  expect(screen.getByText(/No. Denied/)).toBeTruthy();
  await click("Skip the guide");
  expect(close).toHaveBeenCalledWith(false);
});

const incident = { id: "inc_1", ref: "INC-0001", title: "Password guessing", impact: "", severity: "medium", severity_reason: "", status: "INVESTIGATING", status_reason: "", mode: "rule_only", incident_type: "login_attack", source_type: "observed_host",
  next_step: "Follow the runbook", created_at: "2026-01-01T10:00:01Z", first_event_at: "2026-01-01T10:00:00Z", contained_at: null, resolved_at: null, assets: [], identities: [], transitions: [], notes: [], checks: [], plans: [], playbook: [], finding: null, run: null };

test("steps done by hand are recorded and then checked, never just believed", async () => {
  const calls = server({ "GET /incidents/inc_1": incident, "GET /incidents/inc_1/evidence": { events: [], detections: [] }, "POST /incidents/inc_1/confirm": { job_id: "j" } });
  show(<IncidentPage />, "/incidents/inc_1", "/incidents/:id");
  await userEvent.click(await screen.findByRole("button", { name: "Check that it worked" }));
  await userEvent.type(screen.getByRole("dialog").querySelector("textarea")!, "Blocked it in the router");
  await userEvent.click(screen.getByRole("button", { name: "Run the checks" }));
  expect(calls.find((c) => c.method === "POST")).toMatchObject({ url: "/incidents/inc_1/confirm", body: { reason: "Blocked it in the router" } });
  expect(screen.queryByText("Why this is resolved")).toBeNull();
});

test("a computer that stopped reporting is not shown as fine, and a viewer cannot change it", async () => {
  session.permissions = ["read"];
  server({ "GET /systems": { github_token: false, repositories: [], computers: [{ id: "sen_1", asset_id: "a", name: "Laptop", state: "offline", platform: "Linux", version: "1", folders: ["/x"], allow_restore: true, sources: {}, last_seen: "2026-01-01T10:00:00Z", health: "unknown", counts: { files: 2, approved: 0, changed: 0, new: 2 }, inventory: { reported_at: null, approved: 0, new: 0 } }] } });
  show(<Systems />);
  expect(await screen.findByText(/Not reporting/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Approve|Disconnect|Connect/ })).toBeNull();
});
