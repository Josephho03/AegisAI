/** The Hunt search of backend/app/hunting, over recorded events. tests/demo.test.ts holds it to the real server's answers. */
import type { Ev } from "../src/api/types";

type Names = Record<string, string>;
const TERM = /(-)?(?:([a-z_]{1,20}):)?(?:"([^"]*)"|(\S+))/g;
const FACETS = { type: (e: Ev) => e.event_type, outcome: (e: Ev) => e.outcome, asset: (e: Ev) => e.asset_id, account: (e: Ev) => text(e, "account") ?? e.identity_id, ip: (e: Ev) => text(e, "source_ip"), action: (e: Ev) => e.action };
const text = (e: Ev, key: string) => { const v = (e.fields as Record<string, unknown>)[key]; return v === undefined || v === null ? null : String(v); };

export class BadQuery extends Error {}

/** Only a * is a wildcard, as on the server. */
function like(value: string | null | undefined, wanted: string, anywhere = false) {
  if (value === null || value === undefined) return false;
  const v = value.toLowerCase(), w = wanted.toLowerCase();
  if (!w.includes("*")) return anywhere ? v.includes(w) : v === w;
  return new RegExp(`^${w.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "s").test(v);
}

function matcher(query: string, names: Names, fields: string[]) {
  const terms = [...query.trim().matchAll(TERM)].map(([, no, name, quoted, plain]) => {
    const value = quoted ?? plain ?? "";
    if (name && !fields.includes(name)) throw new BadQuery(`'${name}:' is not a field. Use one of: ${fields.join(", ")}.`);
    if (/^[a-z_]{1,20}:$/.test(value) || (value !== "*" && !value.replace(/[* ]/g, ""))) throw new BadQuery("Write something to search for.");
    return { not: !!no, field: name ?? "", value };
  });
  const named = (id: string | null, v: string) => !!id && !!names[id] && (like(id, v) || like(names[id], v, true));
  const hit = (e: Ev, f: string, v: string): boolean => {
    if (f === "type") return like(e.event_type, v);
    if (f === "action") return like(e.action, v);
    if (f === "outcome") return like(e.outcome, v);
    if (f === "run") return like(e.lab_run_id, v);
    if (f === "ip") return like(text(e, "source_ip"), v);
    if (f === "device" || f === "service") return like(text(e, f), v);
    if (f === "source") return like(e.source, v, true) || like(e.source_type, v, true);
    if (f === "path") return like(text(e, "path"), v, true) || like(text(e, "resource"), v, true);
    if (f === "asset") return named(e.asset_id, v);
    const account = like(text(e, "account"), v) || named(e.identity_id, v);
    if (f === "account") return account;
    return account || named(e.asset_id, v) || like(e.event_type, v, true) || like(e.action, v, true) || ["source_ip", "path", "resource", "account", "artifact_text", "name"].some((k) => like(text(e, k), v, true));
  };
  return (e: Ev) => terms.every((t) => hit(e, t.field, t.value) !== t.not);
}

export function search(events: Ev[], names: Names, fields: string[], query: string, hours: number, page: number, now: number) {
  const fits = matcher(query, names, fields), start = now - hours * 3600e3, step = (hours * 3600e3) / 48;
  const found = events.filter((e) => Date.parse(e.timestamp) > start && fits(e));
  const histogram = Array.from({ length: 48 }, (_, i) => ({ t: new Date(start + step * i).toISOString(), events: 0, signals: 0 }));
  for (const e of found) {
    const slot = histogram[Math.min(47, Math.max(0, Math.floor((Date.parse(e.timestamp) - start) / step)))]!;
    slot.events++;
    if (["failure", "denied", "mismatch"].includes(e.outcome)) slot.signals++;
  }
  const facets = Object.fromEntries(Object.entries(FACETS).map(([key, of]) => {
    const count = new Map<string, number>();
    for (const e of found) { const v = of(e); if (v) count.set(v, (count.get(v) ?? 0) + 1); }
    return [key, [...count].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([value, n]) => ({ value, label: names[value] ?? value, count: n }))];
  }));
  return { items: found.slice((page - 1) * 50, page * 50), total: found.length, page, size: 50, facets, names, histogram };
}
