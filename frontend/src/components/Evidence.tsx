import { ChevronDown, ChevronUp } from "lucide-react";
import { useEffect, useState } from "react";
import type { Detection, Ev } from "../api/types";
import { dateTime, sentence, time, words } from "../utils/format";
import { Chip, Empty } from "./ui";

type Change = { field: string; approved: unknown; observed: unknown };
const show = (v: unknown) => (typeof v === "string" ? v.trim().replace(/\s+/g, " ") : JSON.stringify(v));
const TONE: Record<string, "bad" | "warn" | ""> = { mismatch: "bad", failure: "warn", denied: "warn" };

function EventRow({ e, open, toggle, fresh, names = {} }: { e: Ev; open: boolean; toggle: () => void; fresh?: boolean; names?: Record<string, string> }) {
  const changes = (e.fields.changes ?? []) as Change[];
  const plain = Object.entries(e.fields).filter(([k, v]) => k !== "changes" && k !== "artifact_text" && v !== null);
  return <li id={e.id} className={`${TONE[e.outcome] ?? ""} ${fresh ? "fresh" : ""}`}><time dateTime={e.timestamp}>{time(e.timestamp)}</time><span className="dot" aria-hidden /><div className="body">
    <button className="evrow" aria-expanded={open} onClick={toggle}><span><span className="title">{sentence(e.event_type)}: {words(e.action)} {words(e.outcome)}</span><span className="muted">{e.identity_id && !e.fields.source_ip && ` by ${names[e.identity_id] ?? e.identity_id}`}{e.fields.path || e.fields.resource ? ` on ${String(e.fields.path ?? e.fields.resource)}` : e.fields.account ? ` by ${String(e.fields.account)} from ${String(e.fields.source_ip)}` : ""}</span></span>{open ? <ChevronUp size={16} aria-hidden /> : <ChevronDown size={16} aria-hidden />}</button>
    {open && <div className="evdetail stack s">
      {changes.length > 0 && <div className="tablewrap"><table><thead><tr><th>Changed</th><th>Approved</th><th>Observed</th></tr></thead><tbody>{changes.map((c) => <tr key={c.field}><td className="mono">{c.field}</td><td className="mono ok">{show(c.approved)}</td><td className="mono no">{show(c.observed)}</td></tr>)}</tbody></table></div>}
      {typeof e.fields.artifact_text === "string" && <figure><figcaption className="small faint">Untrusted text, shown as evidence</figcaption><blockquote className="observed" style={{ margin: "6px 0 0" }}>{e.fields.artifact_text}</blockquote></figure>}
      <dl className="meta small"><dt>Event</dt><dd className="mono">{e.id}</dd><dt>Source</dt><dd>{e.source}, {words(e.source_type)}</dd><dt>Observed</dt><dd>{dateTime(e.timestamp)} ({new Date(e.timestamp).toISOString()})</dd>{plain.map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt>{words(k)}</dt><dd className="mono">{show(v)}</dd></div>)}</dl>
      <details><summary className="small muted">Raw record</summary><pre className="json">{JSON.stringify(e, null, 2)}</pre></details></div>}</div></li>;
}

export function EventTimeline({ events, focus, freshId, names }: { events: Ev[]; focus?: string; freshId?: string; names?: Record<string, string> }) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [kind, setKind] = useState("");
  useEffect(() => { if (focus) { setKind(""); setOpen((o) => new Set(o).add(focus)); requestAnimationFrame(() => document.getElementById(focus)?.scrollIntoView({ block: "center" })); } }, [focus]);
  const kinds = [...new Set(events.map((e) => e.event_type))], list = kind ? events.filter((e) => e.event_type === kind) : events;
  if (!events.length) return <Empty title="No events yet" />;
  return <div className="stack">{kinds.length > 1 && <div className="row no-print"><select className="input" style={{ width: "auto" }} aria-label="Event type" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All {events.length} events</option>{kinds.map((k) => <option key={k} value={k}>{sentence(k)}</option>)}</select></div>}
    <ol className="timeline">{list.map((e) => <EventRow key={e.id} e={e} names={names} fresh={e.id === freshId} open={open.has(e.id)} toggle={() => setOpen((o) => { const n = new Set(o); if (!n.delete(e.id)) n.add(e.id); return n; })} />)}</ol></div>;
}

const KIND: Record<string, string> = { rule: "Rule", anomaly: "ML anomaly", classifier: "ML text classifier" };
export function DetectionList({ items }: { items: Detection[] }) {
  return <ul className="stack">{items.map((d) => <li key={d.id} id={d.id} className="observed stack s"><div className="row between"><h3>{d.title}</h3><Chip>{KIND[d.kind] ?? d.kind}</Chip></div>{d.techniques.length > 0 && <ul className="row tight">{d.techniques.map((t) => <li key={t.id}><a className="tech" href={t.url} target="_blank" rel="noreferrer">{t.id} {t.name}</a></li>)}</ul>}<p className="muted">{d.explanation.why}</p>
    {d.score !== null && <p className="small">Score <b>{d.score.toFixed(3)}</b>, flagged at {d.threshold?.toFixed(3)} or above</p>}
    {d.explanation.contributions?.length ? <table><thead><tr><th style={{ paddingLeft: 0 }}>What drove the score</th><th className="num">Seen</th><th className="num">Typical</th></tr></thead><tbody>{d.explanation.contributions.map((c) => <tr key={c.feature}><td style={{ paddingLeft: 0 }}>{c.label}</td><td className="num">{c.value}</td><td className="num">{c.typical}</td></tr>)}</tbody></table> : null}
    {d.explanation.note && <p className="small faint">{d.explanation.note}</p>}<p className="small faint mono">{d.detector} · {d.detector_version}</p></li>)}</ul>;
}
