import type { Label } from "./Stage";
import type { Phase, scene } from "./story";

export const DOING: Record<Phase, string> = { attack: "Collecting events", detect: "Detecting", explain: "Explaining", decide: "Deciding", repair: "Repairing", prove: "Checking" };
/** The words beside a system. `off` means it still differs from its approved state, whatever the story says. */
export function labelFor(id: string, name: string, now: ReturnType<typeof scene>, off = false, calm = "As approved"): Label {
  const l = now.looks[id];
  if (l === "hit") return { id, name, note: now.notes[id] ?? "Not as approved", tone: "bad" };
  if (l === "busy") return { id, name, note: "Repairing", tone: "brass" };
  if (l === "safe") return { id, name, note: id === "asset-helpdesk" ? "Attack refused" : "Repair proven", tone: "good" };
  return { id, name, note: off ? "Not as approved" : calm, tone: off ? "warn" : "" };
}
