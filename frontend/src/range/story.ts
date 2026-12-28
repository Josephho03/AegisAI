import type { Activity, Ev, LabRunDetail, LabState, Technique } from "../api/types";
import { sentence } from "../utils/format";
import type { NodeId } from "./engine";

/** One step of the story. It is made only from what was recorded, in the order it happened. */
export type Tone = "" | "bad" | "warn" | "good" | "brass";
export type Phase = "attack" | "detect" | "explain" | "decide" | "repair" | "prove";
export type Beat = {
  key: string; at: string; tag: string; text: string; tone: Tone; phase: Phase; ms: number; node?: NodeId; techniques?: Technique[];
  act: "event" | "change" | "scan" | "repair" | "prove" | "refuse" | "none"; hostile?: boolean; refused?: boolean; incident?: string; status?: string;
};
export const PHASES: { id: Phase; label: string }[] = [{ id: "attack", label: "Attack" }, { id: "detect", label: "Detect" }, { id: "explain", label: "Explain" }, { id: "decide", label: "Decide" }, { id: "repair", label: "Repair" }, { id: "prove", label: "Prove" }];
export const NODE_OF: Record<string, NodeId> = { "asset-identity": "identity", "asset-portal": "portal", "asset-documents": "documents", "asset-helpdesk": "helpdesk", account_compromise: "identity", config_drift: "portal", file_tamper: "documents", agent_injection: "helpdesk" };
export const TARGETS: Record<string, NodeId[]> = { "LAB-01": ["identity"], "LAB-02": ["portal"], "LAB-03": ["documents"], "LAB-04": ["helpdesk"], "LAB-05": ["identity", "portal", "documents"] };

const SAFE = new Set(["RESOLVED"]), WORKING = new Set(["EXECUTING", "VERIFYING"]);

function fromEvent(e: Ev, flagged: Set<string>, name: (id: string | null) => string, ms: number): Beat {
  const f = e.fields as { device?: string; resource?: string; granted_to?: string; changes?: { field: string }[] }, refused = e.outcome === "failure" || e.outcome === "denied";
  const hostile = flagged.has(e.id) || refused || e.outcome === "mismatch" || f.device === "unrecognized-device" || e.event_type === "acl_change" || e.event_type === "artifact";
  const who = name(e.identity_id), what = f.resource ?? "", base = { key: e.id, at: e.timestamp, phase: "attack" as const, ms, node: NODE_OF[e.asset_id], hostile, refused, act: "event" as const };
  if (e.event_type === "auth") return { ...base, tag: refused ? "SIGN-IN REFUSED" : "SIGN-IN", tone: refused ? "warn" : hostile ? "bad" : "", text: `${who}, ${f.device === "unrecognized-device" ? "unrecognized device" : "known device"}` };
  if (e.event_type === "integrity") return { ...base, tag: "FILE CHANGED", tone: "bad", act: "change", ms: ms * 2, text: `${what}: ${(f.changes ?? []).map((c) => c.field).join(", ") || "content"} no longer approved` };
  if (e.event_type === "acl_change") return { ...base, tag: "ACCESS GIVEN", tone: "bad", text: `${name(f.granted_to ?? null)} can now open ${what}, with no change ticket` };
  if (e.event_type === "artifact") return { ...base, tag: "TICKET", tone: "bad", ms: ms * 3, text: String(e.fields.artifact_text ?? "").slice(0, 260) };
  return { ...base, tag: refused ? "REFUSED" : e.action.toUpperCase(), tone: refused ? "warn" : hostile ? "bad" : "", text: `${who} ${e.action === "write" ? "changed" : refused ? "tried to open" : "opened"} ${what}` };
}

const STATUS: Record<string, [string, Tone, Phase, Beat["act"]]> = {
  AWAITING_APPROVAL: ["WAITING FOR YOU", "warn", "decide", "none"], EXECUTING: ["REPAIR", "brass", "repair", "repair"], VERIFYING: ["CHECKING", "brass", "prove", "prove"], RESOLVED: ["PROVEN", "good", "prove", "prove"],
  ROLLBACK_PENDING: ["CHECK FAILED", "bad", "prove", "none"], ROLLED_BACK: ["ROLLED BACK", "warn", "repair", "none"], FAILED: ["FAILED", "bad", "repair", "none"], CONTAINED: ["CONTAINED", "good", "prove", "none"], DISMISSED: ["CLOSED", "", "decide", "none"], REOPENED: ["REOPENED", "warn", "decide", "none"],
};

function fromActivity(a: Activity, run: LabRunDetail): Beat | null {
  const incident = run.incidents.find((i) => i.id === a.incident_id), node = incident && NODE_OF[incident.incident_type], base = { key: `a${a.id}`, at: a.at, node, incident: incident?.id, act: "none" as const, ms: 460 }, ref = incident?.ref ?? "";
  if (a.kind === "incident.created") return { ...base, tag: "INCIDENT", tone: "brass", phase: "detect", text: a.message.replace(" opened:", ":"), status: "NEW" };
  if (a.kind === "investigation") return { ...base, tag: "EXPLAIN", tone: "brass", phase: "explain", act: "scan", ms: 620, text: `${ref}: ${a.message.charAt(0).toLowerCase()}${a.message.slice(1)}` };
  if (a.kind === "policy.denied") return { ...base, tag: "DENIED", tone: "good", phase: "decide", act: "refuse", ms: 1500, text: a.message.replace(/^Denied ([A-Z_]+) on (\S+): ([A-Z_]+)$/, (_, act: string, on: string, code: string) => `${sentence(act.replace("LAB_", ""))} on ${on}: ${sentence(code).toLowerCase()}`) };
  if (a.kind === "verification") return { ...base, tag: "CHECKED", tone: "good", phase: "prove", text: a.message };
  if (a.kind === "job.failed") return { ...base, tag: "ERROR", tone: "bad", phase: "repair", text: a.message };
  if (a.kind !== "incident.status") return null;
  const status = String(a.data.status ?? ""), hit = STATUS[status];
  if (!hit) return null;
  return { ...base, tag: hit[0], tone: hit[1], phase: hit[2], act: hit[3], ms: status === "RESOLVED" ? 900 : 600, text: `${ref}: ${a.message.split(": ").slice(1).join(": ")}`, status };
}

export function story(run: LabRunDetail, state: LabState | null | undefined): Beat[] {
  if (["queued", "running"].includes(run.status) && !run.incidents.length) return [];
  const names = new Map(state?.accounts.map((a) => [a.id, a.name])), name = (id: string | null) => (id ? names.get(id) ?? id : "Someone");
  const flagged = new Set(run.detections.flatMap((d) => d.event_ids)), pace = Math.max(170, Math.min(420, 8500 / Math.max(1, run.events.length)));
  const seen = new Map<string, Beat>();
  for (const d of run.detections) if (!seen.has(d.detector + d.asset_id)) seen.set(d.detector + d.asset_id, { key: d.id, at: d.created_at, tag: "DETECTED", tone: "brass", phase: "detect", act: "scan", ms: 760, node: NODE_OF[d.asset_id], text: d.title, techniques: d.techniques });
  return [...run.events.map((e) => fromEvent(e, flagged, name, pace)), ...seen.values(), ...run.timeline.map((a) => fromActivity(a, run)).filter((b) => b !== null)];
}

/** How everything looks after the first `count` steps. */
export function scene(beats: Beat[], count: number) {
  const looks: Partial<Record<NodeId, "hit" | "busy" | "safe">> = {}, status = new Map<string, string>(), techniques = new Map<string, Technique>(), altered = new Set<NodeId>();
  let phase: Phase | null = null, denied = 0;
  for (const b of beats.slice(0, count)) {
    phase = b.phase;
    if (b.act === "refuse") denied++;
    for (const t of b.techniques ?? []) techniques.set(t.id, t);
    if (b.incident && b.status) status.set(b.incident, b.status);
    if (!b.node) continue;
    if (b.act === "change") altered.add(b.node);
    if (b.phase === "attack") { if (b.hostile && !b.refused) looks[b.node] = "hit"; }
    else if (b.status) looks[b.node] = SAFE.has(b.status) ? "safe" : WORKING.has(b.status) ? "busy" : looks[b.node] ?? "hit";
    if (b.status && !SAFE.has(b.status) && !WORKING.has(b.status) && looks[b.node] === "busy") looks[b.node] = "hit";
  }
  // A place that was only read has nothing to repair. It is safe again once the way in is closed.
  if (status.size && [...status.values()].every((s) => SAFE.has(s))) for (const [node, look] of Object.entries(looks) as [NodeId, string][]) if (look === "hit" && !altered.has(node)) delete looks[node];
  return { looks, altered, status, techniques: [...techniques.values()], phase, denied };
}

const ORDER = ["reconnaissance", "initial-access", "execution", "persistence", "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection", "exfiltration", "impact"];
/** Valid Accounts belongs to four tactics. In these attacks it is how the intruder gets in. */
export const tacticOf = (t: Technique) => (t.id === "T1078" ? "initial-access" : t.tactics.find((x) => ORDER.includes(x)) ?? t.tactics[0] ?? "ai");
/** Techniques by stage, in the order an intrusion usually goes. */
export function chain(techniques: Technique[]) {
  const out = new Map<string, Technique[]>();
  for (const t of [...techniques].sort((a, b) => ORDER.indexOf(tacticOf(a)) - ORDER.indexOf(tacticOf(b)))) out.set(tacticOf(t), [...(out.get(tacticOf(t)) ?? []), t]);
  return [...out];
}
