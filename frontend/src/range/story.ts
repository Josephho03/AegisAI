import type { Activity, Detection, Ev, LabState, RunIncident, Technique } from "../api/types";
import { sentence } from "../utils/format";
import type { NodeId } from "./engine";
import { failed, say, strange } from "./say";

/** One step of the story. It is made only from what was recorded, in the order it happened. */
export type Tone = "" | "bad" | "warn" | "good" | "brass";
export type Phase = "attack" | "detect" | "explain" | "decide" | "repair" | "prove";
export type Beat = {
  key: string; at: string; tag: string; text: string; tone: Tone; phase: Phase; ms: number; node?: NodeId; nodes?: NodeId[]; techniques?: Technique[];
  act: "event" | "change" | "scan" | "repair" | "prove" | "refuse" | "none"; hostile?: boolean; refused?: boolean; incident?: string; status?: string; wrong?: string;
};
/** What a story is told from: a lab run, or the evidence and history of one incident. */
export type Recorded = { status: string; events: Ev[]; detections: Detection[]; incidents: (Pick<RunIncident, "id" | "ref" | "incident_type"> & { asset_ids?: string[] })[]; timeline: Activity[] };
export const PHASES: { id: Phase; label: string }[] = [{ id: "attack", label: "Attack" }, { id: "detect", label: "Detect" }, { id: "explain", label: "Explain" }, { id: "decide", label: "Decide" }, { id: "repair", label: "Repair" }, { id: "prove", label: "Prove" }];

const SAFE = new Set(["RESOLVED"]), WORKING = new Set(["EXECUTING", "VERIFYING"]);
const LOUD = new Set(["acl_change", "artifact", "account_change", "network", "posture", "inventory"]);

/** What a hostile event means for the place it happened in. */
function harm(e: Ev): string {
  const on = `${e.action} ${String((e.fields as { resource?: string }).resource ?? "")}`;
  if (e.event_type === "integrity") return e.asset_id === "asset-portal" ? "Settings weakened" : e.asset_id === "asset-checkout" ? "Page altered" : "Files altered";
  return { auth: "Account taken over", account_change: "Unknown account added", network: "Data leaving", artifact: "Hostile ticket", posture: "Settings weakened", inventory: "Something new", acl_change: "Access changed", file_access: on.startsWith("write") ? "Files altered" : "Intruder reading" }[e.event_type] ?? "Not as approved";
}

function fromEvent(e: Ev, flagged: Set<string>, name: (id: string | null) => string, ms: number): Beat {
  const refused = failed(e), change = e.event_type === "integrity" && e.outcome === "mismatch", ticketed = !!(e.fields as { change_ticket?: string }).change_ticket;
  const hostile = flagged.has(e.id) || refused || change || strange(e) || (LOUD.has(e.event_type) && !ticketed && e.event_type !== "network");
  const base = { key: e.id, at: e.timestamp, phase: "attack" as const, node: e.asset_id, hostile, refused, act: change ? ("change" as const) : ("event" as const), ...say(e, name) };
  return { ...base, tone: refused ? "warn" : hostile ? "bad" : "", wrong: harm(e), ms: change ? ms * 2 : e.event_type === "artifact" ? ms * 3 : ms };
}

const STATUS: Record<string, [string, Tone, Phase, Beat["act"]]> = {
  AWAITING_APPROVAL: ["WAITING FOR YOU", "warn", "decide", "none"], EXECUTING: ["REPAIR", "brass", "repair", "repair"], VERIFYING: ["CHECKING", "brass", "prove", "prove"], RESOLVED: ["PROVEN", "good", "prove", "prove"],
  ROLLBACK_PENDING: ["CHECK FAILED", "bad", "prove", "none"], ROLLED_BACK: ["ROLLED BACK", "warn", "repair", "none"], FAILED: ["FAILED", "bad", "repair", "none"], CONTAINED: ["CONTAINED", "good", "prove", "none"], DISMISSED: ["CLOSED", "", "decide", "none"], REOPENED: ["REOPENED", "warn", "decide", "none"],
};

function fromActivity(a: Activity, run: Recorded): Beat | null {
  const incident = run.incidents.find((i) => i.id === a.incident_id), about = incident ? [...new Set(run.detections.filter((d) => d.incident_type === incident.incident_type).map((d) => d.asset_id))] : [], nodes = about.length ? about : incident?.asset_ids ?? [];
  const base = { key: `a${a.id}`, at: a.at, node: nodes[0], nodes, incident: incident?.id, act: "none" as const, ms: 460 }, ref = incident?.ref ?? "";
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

export function story(run: Recorded, state?: LabState | null, names?: Record<string, string>): Beat[] {
  if (["queued", "running"].includes(run.status) && !run.incidents.length) return [];
  const known = new Map([...(state?.accounts ?? []).map((a) => [a.id, a.name] as const), ...Object.entries(names ?? {})]), name = (id: string | null) => (id ? known.get(id) ?? id : "Someone");
  const flagged = new Set(run.detections.flatMap((d) => d.event_ids)), pace = Math.max(170, Math.min(420, 8500 / Math.max(1, run.events.length)));
  const seen = new Map<string, Beat>();
  for (const d of run.detections) if (!seen.has(d.detector + d.asset_id)) seen.set(d.detector + d.asset_id, { key: d.id, at: d.created_at, tag: "DETECTED", tone: "brass", phase: "detect", act: "scan", ms: 760, node: d.asset_id, text: d.title, techniques: d.techniques });
  return [...run.events.map((e) => fromEvent(e, flagged, name, pace)), ...seen.values(), ...run.timeline.map((a) => fromActivity(a, run)).filter((b) => b !== null)];
}

/** How everything looks after the first `count` steps. */
export function scene(beats: Beat[], count: number) {
  const looks: Partial<Record<NodeId, "hit" | "busy" | "safe">> = {}, status = new Map<string, string>(), techniques = new Map<string, Technique>(), altered = new Set<NodeId>(), notes: Partial<Record<NodeId, string>> = {};
  let phase: Phase | null = null, denied = 0;
  for (const b of beats.slice(0, count)) {
    phase = b.phase;
    if (b.act === "refuse") denied++;
    for (const t of b.techniques ?? []) techniques.set(t.id, t);
    if (b.incident && b.status) status.set(b.incident, b.status);
    for (const node of b.nodes ?? (b.node ? [b.node] : [])) {
      if (b.act === "change") altered.add(node);
      if (b.phase === "attack") { if (b.hostile && !b.refused) { looks[node] = "hit"; notes[node] = b.wrong ?? notes[node]; } }
      else if (b.status) looks[node] = SAFE.has(b.status) ? "safe" : WORKING.has(b.status) ? "busy" : looks[node] ?? "hit";
      if (b.status && !SAFE.has(b.status) && !WORKING.has(b.status) && looks[node] === "busy") looks[node] = "hit";
    }
  }
  // A place that was only read has nothing to repair. It is safe again once the way in is closed.
  if (status.size && [...status.values()].every((s) => SAFE.has(s))) for (const [node, look] of Object.entries(looks)) if (look === "hit" && !altered.has(node)) delete looks[node];
  return { looks, notes, altered, status, techniques: [...techniques.values()], phase, denied };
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
