import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, query } from "../api/client";
import { DEMO } from "../app/demo";
import type { Audit as Row, Check, Decision, Detection, Ev, Finding, IncidentRow, Paged, Plan, Transition } from "../api/types";
import { AuditTable } from "../components/AuditTable";
import { StartHere } from "../components/Spaces";
import { Checks, Empty, Load, Notice, PageHead, Pager, Severity, Status } from "../components/ui";
import { dateTime, MODE, sentence, time, words } from "../utils/format";

export function Reports() {
  const [page, setPage] = useState(1), q = useQuery({ queryKey: ["reports", page], queryFn: () => api<Paged<IncidentRow>>(`/reports?page=${page}`), placeholderData: keepPreviousData });
  return <><PageHead title="Reports">One report per incident, built from stored records each time you open it.</PageHead><section className="card flush"><Load q={q}>{(d) => <>{d.items.length ? <div className="tablewrap"><table className="stackable"><thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Opened</th>{!DEMO && <th>Export</th>}</tr></thead><tbody>{d.items.map((i) => <tr key={i.id}><td><Link className="title" to={`/reports/${i.id}`}>{i.title}</Link><div className="small faint mono">{i.ref}</div></td><td data-l="Severity"><Severity level={i.severity} /></td><td data-l="Status"><Status value={i.status} /></td><td data-l="Opened">{dateTime(i.created_at)}</td>{!DEMO && <td data-l="Export"><span className="row tight"><a className="btn sm" href={`/api/v1/incidents/${i.id}/report?format=json`}>JSON</a><a className="btn sm" href={`/api/v1/incidents/${i.id}/report?format=csv`}>CSV</a></span></td>}</tr>)}</tbody></table></div> : <Empty title="No reports yet">Reports appear when there are incidents. <StartHere /></Empty>}<Pager page={page} size={20} total={d.total} onPage={setPage} /></>}</Load></section></>;
}

type Report = { generated_at: string; content_hash: string; incident: IncidentRow; timeline: Transition[]; events: Ev[]; detections: Detection[]; finding: Finding | null; plans: Plan[]; policy_decisions: Decision[]; verification: Check[]; limitations: string[] };
export function ReportPage() {
  const { id = "" } = useParams(), q = useQuery({ queryKey: ["report", id], queryFn: () => api<Report>(`/incidents/${id}/report`) });
  return <Load q={q} height={600}>{(r) => { const i = r.incident; return <><PageHead title={`${i.ref}: ${i.title}`} actions={<><button className="btn primary" onClick={() => window.print()}>Print</button>{!DEMO && <><a className="btn" href={`/api/v1/incidents/${id}/report?format=json`}>JSON</a><a className="btn" href={`/api/v1/incidents/${id}/report?format=csv`}>CSV</a></>}</>}>{i.source_type === "observed_host" || i.source_type === "observed_github" ? "Report built from real recorded data." : "Defensive lab report with fictional data."} Generated {dateTime(r.generated_at)}.</PageHead><div className="stack" style={{ maxWidth: 980 }}>
    <section className="card stack"><div className="row"><Severity level={i.severity} /><Status value={i.status} /></div><p>{r.finding?.body.summary ?? i.impact}</p><dl className="meta"><dt>Mode</dt><dd>{MODE[i.mode]}</dd><dt>Data</dt><dd>{sentence(i.source_type)}</dd><dt>First event</dt><dd>{dateTime(i.first_event_at)}</dd><dt>Contained</dt><dd>{i.contained_at ? dateTime(i.contained_at) : "No"}</dd><dt>Resolved</dt><dd>{i.resolved_at ? dateTime(i.resolved_at) : "No"}</dd>{r.finding && <><dt>Explained by</dt><dd>{r.finding.is_fallback ? "Offline template, no AI" : `${r.finding.provider}: ${r.finding.model}`}</dd></>}</dl></section>
    {r.finding && <section className="card stack"><h2>Evidence and interpretation</h2><ul className="stack s">{r.finding.body.observed_facts.map((f, k) => <li key={k} className="observed">{f.text}<div className="small faint mono break">{f.evidence_ids.slice(0, 3).join(", ")}</div></li>)}</ul><ul className="stack s">{r.finding.body.hypotheses.map((h, k) => <li key={k} className="interpreted">{h.text}<div className="small muted">{h.ambiguity}</div></li>)}</ul></section>}
    <section className="card stack"><h2>Decisions and actions</h2>{r.plans.flatMap((p) => p.actions).length ? <ul className="stack s">{r.plans.flatMap((p) => p.actions).map((a) => <li key={a.id}><div className="row between"><b style={{ fontWeight: 500 }}>{a.title} on <span className="mono">{a.target}</span></b><Status value={a.status} /></div><p className="small muted">{a.approval ? `${sentence(a.approval.decision)}d by ${a.approval.actor}: ${a.approval.reason}`.replace("Rejectd", "Rejected") : a.decision?.reason}</p></li>)}</ul> : <p className="muted">No actions were planned.</p>}</section>
    <section className="card stack"><h2>Verification</h2>{r.verification.length ? <Checks items={r.verification} /> : <p className="muted">No checks have run.</p>}</section>
    <section className="card stack"><h2>Timeline</h2><ol className="timeline">{r.timeline.map((t) => <li key={t.id}><time>{time(t.at)}</time><span className="dot" /><div className="body">{sentence(t.to_status)}<div className="small muted">{t.reason}</div></div></li>)}</ol><p className="small faint">{r.events.length} events and {r.detections.length} detections are included in the JSON and CSV exports.</p></section>
    <Notice><b>Limitations.</b> {r.limitations.join(" ")}</Notice><p className="small faint mono break">Content hash {r.content_hash}</p></div></>; }}</Load>;
}

export function Audit() {
  const [p, setP] = useSearchParams(), qtext = p.get("q") ?? "", outcome = p.get("outcome") ?? "", page = Number(p.get("page")) || 1, [text, setText] = useState(qtext);
  const q = useQuery({ queryKey: ["audit", qtext, outcome, page], queryFn: () => api<Paged<Row>>(`/audit${query({ q: qtext, outcome, page })}`), placeholderData: keepPreviousData });
  const chain = useQuery({ queryKey: ["integrity"], queryFn: () => api<{ intact: boolean; checked: number; first_broken_id: number | null }>("/audit/integrity") });
  const set = (next: Record<string, string>) => setP(Object.fromEntries(Object.entries({ q: qtext, outcome, ...next }).filter(([, v]) => v)));
  return <><PageHead title="Audit">The application can add records but never edit them. A hash chain makes later changes visible; it cannot prevent them.</PageHead><div className="stack">
    {chain.data && <Notice tone={chain.data.intact ? "good" : "bad"}>{chain.data.intact ? <><b>Hash chain intact.</b> {chain.data.checked} records checked.</> : <><b>The chain breaks at record {chain.data.first_broken_id}.</b> Something changed it after it was written.</>}</Notice>}
    <section className="card flush"><div className="filters pad"><form className="search" role="search" onSubmit={(e) => { e.preventDefault(); set({ q: text, page: "" }); }}><Search size={16} aria-hidden /><input aria-label="Filter audit records" placeholder="Actor, action, id or reason" value={text} onChange={(e) => setText(e.target.value)} /></form><select className="input" aria-label="Outcome" value={outcome} onChange={(e) => set({ outcome: e.target.value, page: "" })}><option value="">Any outcome</option>{["success", "denied", "failure"].map((o) => <option key={o} value={o}>{sentence(words(o))}</option>)}</select></div>
      <Load q={q}>{(d) => <>{d.items.length ? <AuditTable items={d.items} /> : <Empty title="No records match"><button className="btn" onClick={() => { setText(""); setP({}); }}>Clear filters</button></Empty>}<Pager page={page} size={30} total={d.total} onPage={(n) => set({ page: String(n) })} /></>}</Load></section></div></>;
}
