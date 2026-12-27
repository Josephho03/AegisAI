import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeAll, beforeEach, expect, test } from "vitest";
import { action, server, session, show } from "./helpers";
import { ActionCard } from "../src/components/ActionCard";

beforeAll(() => { // jsdom has no modal dialogs
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
beforeEach(() => { session.permissions = ["read", "investigate", "respond"]; });
afterEach(cleanup);

test("approval needs a reason and sends the exact action hash before it runs", async () => {
  const calls = server({ "POST /actions/act_1/approve": {}, "POST /actions/act_1/execute": {} });
  show(<ActionCard action={action()} incidentStatus="AWAITING_APPROVAL" planOpen />);
  await userEvent.click(screen.getByRole("button", { name: "Review and approve" }));
  const dialog = within(screen.getByRole("dialog"));
  const confirm = dialog.getByRole("button", { name: "Approve and run" });
  expect(confirm).toHaveProperty("disabled", true);
  expect(dialog.getByText("+ debug: false")).toBeTruthy();
  await userEvent.type(dialog.getByRole("textbox"), "Matches the evidence");
  await userEvent.click(confirm);
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(2));
  expect(calls[0]).toMatchObject({ url: "/actions/act_1/approve", body: { action_hash: "a".repeat(64), reason: "Matches the evidence" } });
  expect(calls[1]!.url).toBe("/actions/act_1/execute");
});

test("approving without running does not call execute", async () => {
  const calls = server({ "POST /actions/act_1/approve": {} });
  show(<ActionCard action={action()} incidentStatus="AWAITING_APPROVAL" planOpen />);
  await userEvent.click(screen.getByRole("button", { name: "Review and approve" }));
  await userEvent.type(screen.getByRole("textbox"), "Checked");
  await userEvent.click(screen.getByRole("checkbox"));
  await userEvent.click(screen.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.map((c) => c.url)).toEqual(["/actions/act_1/approve"]);
});

test("a refused approval shows the server's reason", async () => {
  server({ "POST /actions/act_1/approve": new Response(JSON.stringify({ error: { code: "stale", message: "The lab state changed" } }), { status: 409 }) });
  show(<ActionCard action={action()} incidentStatus="AWAITING_APPROVAL" planOpen />);
  await userEvent.click(screen.getByRole("button", { name: "Review and approve" }));
  await userEvent.type(screen.getByRole("textbox"), "Checked");
  await userEvent.click(screen.getByRole("button", { name: "Approve and run" }));
  expect(await screen.findByText(/The lab state changed/)).toBeTruthy();
});

test("a viewer sees why the buttons are disabled", () => {
  session.permissions = ["read"];
  show(<ActionCard action={action()} incidentStatus="AWAITING_APPROVAL" planOpen />);
  expect(screen.getByRole("button", { name: "Review and approve" })).toHaveProperty("disabled", true);
  expect(screen.getByText(/Your role can view actions/)).toBeTruthy();
});

test("a failed verification never reads as success and offers the rollback", () => {
  const execution = { id: "exe_1", status: "EXECUTED", attempt: 1, error: null, duration_ms: 12, pre_state_hash: "b".repeat(64), post_state_hash: "c".repeat(64) };
  show(<ActionCard action={action({ status: "VERIFY_FAILED", execution } as never)} incidentStatus="ROLLBACK_PENDING" planOpen={false} />);
  expect(screen.getByText(/did not fix the problem/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Review rollback" })).toBeTruthy();
  expect(screen.queryByText("Verified")).toBeNull();
});

test("a denied proposal shows the policy code and has no approve button", () => {
  show(<ActionCard action={action({ status: "DENIED", decision: { effect: "deny", code: "OUT_OF_SCOPE", reason: "Not named by the evidence" } } as never)} incidentStatus="AWAITING_APPROVAL" planOpen />);
  expect(screen.getByText(/OUT_OF_SCOPE/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Review and approve" })).toBeNull();
});

test("an action that needs two people does not offer to run after the first approval", async () => {
  const calls = server({ "POST /actions/act_1/approve": {} });
  show(<ActionCard action={action({ approvals_needed: 2 })} incidentStatus="AWAITING_APPROVAL" planOpen />);
  expect(screen.getByText("Nobody has approved it yet.", { exact: false })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Review and approve" }));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.queryByRole("checkbox")).toBeNull();
  await userEvent.type(dialog.getByRole("textbox"), "Checked by me");
  await userEvent.click(dialog.getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(calls.map((c) => c.url)).toEqual(["/actions/act_1/approve"]);
});

test("someone who already approved is told to wait for a second person", () => {
  show(<ActionCard action={action({ approvals_needed: 2, approved_by: ["responder@aegis.local"] })} incidentStatus="AWAITING_APPROVAL" planOpen />);
  expect(screen.getByRole("button", { name: "Review and approve" })).toHaveProperty("disabled", true);
  expect(screen.getByText(/Someone else must approve it too/)).toBeTruthy();
});
