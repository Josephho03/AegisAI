import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { BellPlus, Bookmark, Sparkles, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post, query } from "../api/client";
import type { Ev, Paged } from "../api/types";
import { useCan, useLab } from "../app/session";
import { useAct } from "../components/ActionCard";
import { EventTimeline } from "../components/Evidence";
import { Empty, Load, Modal, Notice, PageHead, Pager, Segmented, Thinking } from "../components/ui";
import { dateTime, sentence } from "../utils/format";

type Facet = { value: string; label: string; count: number };
type Found = Paged<Ev> & { facets: Record<string, Facet[]>; names: Record<string, string>; histogram: { t: string; events: number; signals: number }[] };
type Saved = { id: string; name: string; query: string; created_by: string };
type Draft = { query: string; hours: number; by: string; fallback: boolean; note: string };
const quote = (v: string) => (/[\s"]/.test(v) ? `"${v.replaceAll('"', "")}"` : v);
const SPANS = [["1", "1 hour"], ["24", "24 hours"], ["168", "7 days"], ["720", "30 days"]].map(([id, label]) => ({ id: id!, label: label! }));

export function Hunt() {
  const [p, setP] = useSearchParams(), q = p.get("q") ?? "", hours = p.get("hours") ?? "168", page = Number(p.get("page") ?? 1), lab = useLab(), can = useCan("investigate"), write = useCan("respond");
  const [text, setText] = useState(q), [said, setSaid] = useState(""), [help, setHelp] = useState(false), [naming, setNaming] = useState<string>(), act = useAct();
  useEffect(() => setText(q), [q]);
  const go = (next: Record<string, string>) => setP(Object.fromEntries(Object.entries({ q, hours, ...next }).filter(([, v]) => v)));
  const found = useQuery({ queryKey: ["hunt", q, hours, page], queryFn: () => api<Found>(`/hunt${query({ q, hours, page })}`), placeholderData: keepPreviousData, retry: false });
  const saved = useQuery({ queryKey: ["hunts"], queryFn: () => api<{ items: Saved[] }>("/hunts") }), fields = useQuery({ queryKey: ["hunt-fields"], queryFn: () => api<{ fields: Record<string, string> }>("/hunt/fields"), staleTime: Infinity });
  const ask = useMutation({ mutationFn: () => post<Draft>("/hunt/draft", { text: said }), onSuccess: (d) => go({ q: d.query, hours: SPANS.find((s) => Number(s.id) >= d.hours)?.id ?? "720" }) });
  const add = (field: string, value: string, not = false) => go({ q: `${q} ${not ? "-" : ""}${field}:${quote(value)}`.trim() });
  const examples = lab ? ["failed sign-ins by Devin", "files changed without approval", "who opened the payroll file"] : ["failed sign-ins in the last hour", "new startup items this week", "changed files"];
  return <><PageHead title="Hunt" actions={<Segmented label="Time range" value={hours} onChange={(h) => go({ hours: h })} options={SPANS} />}>Search every recorded event. Describe what you want, or write the search yourself.</PageHead>
    <section className="card hunt"><form className="row" onSubmit={(e) => { e.preventDefault(); if (said.trim().length > 2) ask.mutate(); }}><Sparkles size={19} aria-hidden color="var(--accent)" /><input className="input" aria-label="Describe what to look for" placeholder={`In plain words: ${examples[0]}`} value={said} maxLength={400} onChange={(e) => setSaid(e.target.value)} /><button className="btn" disabled={ask.isPending || said.trim().length < 3}>{ask.isPending ? "Writing…" : "Write the search"}</button></form>
      <form className="row" onSubmit={(e) => { e.preventDefault(); go({ q: text.trim() }); }}><span className="mono prompt" aria-hidden>&gt;</span><input className="input mono" aria-label="Search query" placeholder="type:auth outcome:failure" spellCheck={false} value={text} maxLength={400} onChange={(e) => setText(e.target.value)} /><button className="btn primary">Search</button></form>
      <div className="row between small"><span className="muted">{ask.data ? <>Written by {ask.data.by === "word matching" ? "word matching, not an AI model" : ask.data.by}. {ask.data.note} Check it before you rely on it.</> : <>Try: {examples.map((x, i) => <span key={x}>{i > 0 && ", "}<button type="button" className="linkish" onClick={() => setSaid(x)}>{x}</button></span>)}</>}</span>
        <span className="row tight"><button type="button" className="btn ghost sm" aria-expanded={help} onClick={() => setHelp(!help)}>How to write a search</button>{can && q && <button type="button" className="btn ghost sm" onClick={() => setNaming("")}><Bookmark size={14} aria-hidden />Save</button>}{write && q && <Link className="btn ghost sm" to={`/rules?new=${encodeURIComponent(q)}`}><BellPlus size={14} aria-hidden />Make it a rule</Link>}</span></div>
      {help && fields.data && <div className="helpbox"><p className="muted">Put a field, a colon and a value. A minus in front leaves things out, words on their own match any text, and words with spaces need quotes.</p><dl className="meta">{Object.entries(fields.data.fields).map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt className="mono">{k}:</dt><dd>{v}</dd></div>)}</dl></div>}
      {ask.isPending && <Thinking label="Writing the search…" />}{(ask.error ?? found.error) && <Notice tone="bad">{(ask.error ?? found.error)?.message}</Notice>}</section>
    {saved.data && saved.data.items.length > 0 && <div className="row tight saved" aria-label="Saved searches">{saved.data.items.map((s) => <span key={s.id} className="savedhunt"><button onClick={() => go({ q: s.query })} title={s.query}>{s.name}</button>{can && <button aria-label={`Delete ${s.name}`} onClick={() => act.mutate(() => post(`/hunts/${s.id}/delete`))}><Trash2 size={13} /></button>}</span>)}</div>}
    {!found.error && <Load q={found} height={420}>{(d) => { const max = Math.max(1, ...d.histogram.map((b) => b.events)), kinds = Object.entries(d.facets).filter(([, v]) => v.length); return <div className="grid" style={{ marginTop: 20 }}>
      <aside className="c3 stack facets" aria-label="Narrow the results">{kinds.map(([field, list]) => <section key={field}><h3>{field === "ip" ? "IP address" : sentence(field)}</h3><ul>{list.map((f) => <li key={f.value}><button onClick={() => add(field, f.label.includes(" ") || field === "account" || field === "asset" ? f.label : f.value)} title={`Only ${f.label}`}><i style={{ width: `${(f.count / Math.max(1, list[0]!.count)) * 100}%` }} /><span>{f.label}</span><b className="mono">{f.count}</b></button><button className="not" aria-label={`Leave out ${f.label}`} title="Leave out" onClick={() => add(field, f.label.includes(" ") || field === "account" || field === "asset" ? f.label : f.value, true)}>−</button></li>)}</ul></section>)}</aside>
      <div className="c9 stack"><section className="card"><div className="row between"><h2>{d.total} event{d.total === 1 ? "" : "s"}</h2><span className="row small muted"><span className="row tight"><i className="key" />Events</span><span className="row tight"><i className="key bad" />Refused or mismatched</span></span></div>
        <div className="bars tall" role="img" aria-label={`${d.total} events, spread over ${SPANS.find((s) => s.id === hours)?.label ?? hours}`}>{d.histogram.map((b) => <i key={b.t} title={`${dateTime(b.t)}: ${b.events} events, ${b.signals} refused or mismatched`} style={{ height: `${Math.max(b.events ? 4 : 1.5, (b.events / max) * 100)}%` }}><b style={{ height: b.events ? `${(b.signals / b.events) * 100}%` : 0 }} /></i>)}</div>
        <div className="row between small faint"><span>{d.histogram[0] && dateTime(d.histogram[0].t)}</span><span>Now</span></div></section>
        <section className="card flush"><div style={{ padding: "18px 20px" }}>{d.items.length ? <EventTimeline key={`${q}${page}`} events={d.items} names={d.names} /> : <Empty title="Nothing matches">Try a longer time range or remove a word.</Empty>}</div><Pager page={d.page} size={50} total={d.total} onPage={(n) => go({ page: String(n) })} /></section></div></div>; }}</Load>}
    {naming !== undefined && <Modal title="Save this search" onClose={() => setNaming(undefined)}><form className="stack" style={{ padding: 0 }} onSubmit={(e) => { e.preventDefault(); act.mutate(() => post("/hunts", { name: naming.trim(), query: q }), { onSuccess: () => setNaming(undefined) }); }}><p className="mono break">{q}</p><label className="field"><span>Name</span><input className="input" autoFocus minLength={2} maxLength={80} required value={naming} onChange={(e) => setNaming(e.target.value)} /></label><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" disabled={act.isPending || naming.trim().length < 2}>Save search</button></div></form></Modal>}</>;
}
