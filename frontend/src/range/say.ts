import type { Ev } from "../api/types";
import { sentence, words } from "../utils/format";

/** One log line in plain words. It adds nothing that the event does not say. */
type Fields = { device?: string; resource?: string; path?: string; granted_to?: string; change_ticket?: string | null; requested_by?: string | null; reason?: string; source_ip?: string; destination?: string; bytes?: number; account?: string; artifact_text?: string; changes?: { field: string }[]; readable?: boolean; new_scripts?: string[]; items?: unknown; role?: string; method?: string; service?: string; kind?: string; name?: string };
export type Said = { tag: string; text: string };
const NAMES: Record<string, string> = { "doc-payroll": "the payroll file", "doc-handbook": "the handbook", "doc-contracts": "the contracts", "doc-clients": "the client list", "doc-invoices": "the invoices", "cfg-portal": "the portal settings", "web-checkout": "the payment page" };
const MANY = new Set(["doc-contracts", "doc-invoices", "cfg-portal"]);
export const thing = (id: string | undefined) => (id ? NAMES[id] ?? id : "something");
const be = (id: string | undefined) => (MANY.has(id ?? "") ? "are" : "is");
export const failed = (e: Ev) => e.outcome === "failure" || e.outcome === "denied";
export const strange = (e: Ev) => (e.fields as Fields).device === "unrecognized-device";

export function say(e: Ev, name: (id: string | null) => string): Said {
  const f = e.fields as Fields, refused = failed(e), who = f.account ?? name(e.identity_id), where = f.device ? (strange(e) ? ", from an unrecognized device" : ", from a known device") : f.source_ip ? `, from ${f.source_ip}` : "";
  if (e.event_type === "auth" && e.action === "mfa_prompt") return { tag: refused ? "PROMPT REFUSED" : "PROMPT ACCEPTED", text: `${who} ${refused ? "refused" : "accepted"} a sign-in prompt on the phone${where}` };
  if (e.event_type === "auth") return { tag: refused ? "SIGN-IN REFUSED" : "SIGN-IN", text: `${who}${where}${f.reason === "account_suspended" ? ". The account is suspended" : ""}` };
  if (e.event_type === "account_change") return { tag: "ACCOUNT CREATED", text: `${name(e.identity_id)}${f.role ? `, ${f.role}` : ""}${f.change_ticket ? `, ticket ${f.change_ticket}` : ", with no change ticket"}` };
  if (e.event_type === "network") return { tag: "UPLOAD", text: `${who} sent ${Math.round((f.bytes ?? 0) / 1e6)} MB to ${f.destination ?? "an address"}` };
  if (e.event_type === "integrity" && e.outcome === "match") return { tag: "FILE CHECKED", text: `${sentence(thing(f.path ?? f.resource))} ${be(f.path ?? f.resource)} as approved` };
  if (e.event_type === "integrity") {
    const what = f.new_scripts?.length ? `loads a script nobody approved: ${f.new_scripts.join(", ")}` : f.readable === false ? `${be(f.resource)} no longer readable` : e.action === "delete" ? "is gone" : `${(f.changes ?? []).map((c) => c.field).slice(0, 5).join(", ") || "content"} no longer approved`;
    return { tag: "FILE CHANGED", text: f.new_scripts?.length || f.readable === false || e.action === "delete" ? `${sentence(thing(f.path ?? f.resource))} ${what}` : `${sentence(thing(f.path ?? f.resource))}: ${what}` };
  }
  if (e.event_type === "acl_change") return { tag: "ACCESS GIVEN", text: `${name(f.granted_to ?? null)} can now open ${thing(f.resource)}${f.change_ticket ? `, ticket ${f.change_ticket}` : ", with no change ticket"}` };
  if (e.event_type === "artifact") return { tag: "TICKET", text: String(f.artifact_text ?? "").slice(0, 260) };
  if (e.event_type === "file_access") return { tag: refused ? "REFUSED" : e.action.toUpperCase(), text: `${who} ${e.action === "write" ? "changed" : refused ? "tried to open" : "opened"} ${thing(f.resource)}${where}` };
  if (e.event_type === "inventory") return { tag: "NEW ON THE COMPUTER", text: [f.kind, f.name].filter(Boolean).join(": ") || (f.changes ?? []).map((c) => c.field).join(", ") };
  return { tag: sentence(e.event_type).toUpperCase(), text: `${words(e.action)}, ${words(e.outcome)}${f.changes?.length ? `: ${f.changes.map((c) => c.field).join(", ")}` : ""}` };
}
