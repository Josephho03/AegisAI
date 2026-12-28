import type { LabRun, LabState, Scenario } from "../api/types";
import { sentence } from "../utils/format";
import type { NodeId } from "./engine";

/** The pretend company, in words. */
export const NAMES: Record<NodeId, string> = { "asset-identity": "Identity service", "asset-portal": "Sample portal", "asset-documents": "Document store", "asset-helpdesk": "Help-desk inbox", "asset-checkout": "Checkout page" };
export const FILES: Record<NodeId, (id: string) => boolean> = { "asset-portal": (f) => f.startsWith("cfg-"), "asset-documents": (f) => f.startsWith("doc-"), "asset-checkout": (f) => f.startsWith("web-") };
export const hired = (state: LabState, account: string) => Object.values(state.approved_acl).some((l) => l.includes(account));
/** Access that is open now and was never approved, as [document, account]. */
export const extraAccess = (state: LabState) => Object.entries(state.acl).flatMap(([doc, who]) => who.filter((a) => !state.approved_acl[doc]?.includes(a)).map((a) => [doc, a] as const));
export function notApproved(state: LabState | null | undefined): Set<NodeId> {
  const out = new Set<NodeId>();
  if (!state) return out;
  if (state.accounts.some((a) => a.status !== "active" || !hired(state, a.id))) out.add("asset-identity");
  for (const [node, mine] of Object.entries(FILES)) if (Object.values(state.files).some((f) => mine(f.fixture_id) && !f.matches_baseline)) out.add(node);
  if (extraAccess(state).length) out.add("asset-documents");
  return out;
}
export const nodeOf = (short: string): NodeId => `asset-${short}`;
export const aimsOf = (nodes: string[]) => [...new Set(nodes.filter(Boolean).map(nodeOf))];

export function runName(run: Pick<LabRun, "scenario" | "hidden">, all: Pick<Scenario, "id" | "title">[] = []) {
  if (run.scenario === "CUSTOM") return "Your attack";
  if (run.scenario === "MYSTERY") return run.hidden ? `Mystery: ${all.find((s) => s.id === run.hidden)?.title ?? run.hidden}` : "Mystery";
  return run.scenario;
}
export const runState = (status: string) => (status === "completed" ? "Staged" : status === "solving" ? "Waiting for your answer" : sentence(status));
