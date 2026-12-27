import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, query } from "../api/client";
import type { IncidentRow, Paged } from "../api/types";
import { useLab } from "../app/session";
import { StartHere } from "../components/Spaces";
import { IncidentTable } from "../components/IncidentTable";
import { Empty, Load, PageHead, Pager } from "../components/ui";
import { sentence } from "../utils/format";

const STATUSES = ["NEW", "TRIAGED", "INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL", "EXECUTING", "VERIFYING", "CONTAINED", "ROLLBACK_PENDING", "ROLLED_BACK", "FAILED", "REOPENED", "RESOLVED", "DISMISSED"];

export function Incidents() {
  const [p, setP] = useSearchParams(), lab = useLab();
  const get = (k: string) => p.get(k) ?? "";
  const set = (next: Record<string, string>) => setP((old) => { const n = new URLSearchParams(old); n.delete("page"); for (const [k, v] of Object.entries(next)) if (v) n.set(k, v); else n.delete(k); return n; });
  const page = Number(get("page")) || 1, sort = get("sort") || "created", order = get("order") || "desc", urlQ = get("q");
  const [text, setText] = useState(urlQ);
  useEffect(() => setText(urlQ), [urlQ]);
  const filters = { q: urlQ, status: get("status"), severity: get("severity"), stage: get("stage"), benchmark: get("benchmark"), owner: get("owner") };
  const q = useQuery({ queryKey: ["incidents", filters, sort, order, page], queryFn: () => api<Paged<IncidentRow>>(`/incidents${query({ ...filters, sort, order, page, size: 20 })}`), placeholderData: keepPreviousData });
  const filtered = Object.values(filters).some(Boolean);
  return <><PageHead title="Incidents">An incident closes as resolved only after independent checks pass.</PageHead>
    <section className="card flush"><div className="filters pad">
      <form className="search" role="search" onSubmit={(e) => { e.preventDefault(); set({ q: text }); }}><Search size={16} aria-hidden /><input aria-label="Filter by id, title or asset" placeholder="Id, title or asset" value={text} onChange={(e) => setText(e.target.value)} onBlur={() => text !== urlQ && set({ q: text })} /></form>
      <select className="input" aria-label="Status" value={filters.status} onChange={(e) => set({ status: e.target.value })}><option value="">Any status</option><option value="active">Active</option>{STATUSES.map((s) => <option key={s} value={s}>{sentence(s)}</option>)}</select>
      <select className="input" aria-label="Severity" value={filters.severity} onChange={(e) => set({ severity: e.target.value })}><option value="">Any severity</option>{["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{sentence(s)}</option>)}</select>
      <select className="input" aria-label="Stage reached" value={filters.stage} onChange={(e) => set({ stage: e.target.value })}><option value="">Any stage</option><option value="investigated">Investigated</option><option value="acted">Acted on</option><option value="contained">Contained</option><option value="verified">Recovery verified</option></select>
      <select className="input" aria-label="Owner" value={filters.owner} onChange={(e) => set({ owner: e.target.value })}><option value="">Any owner</option><option value="me">Mine</option><option value="none">No owner</option></select>
      {lab && <select className="input" aria-label="Source" value={filters.benchmark} onChange={(e) => set({ benchmark: e.target.value })}><option value="">Lab runs</option><option value="true">Benchmark runs</option></select>}
      {filtered && <button className="btn ghost" onClick={() => setP({})}>Clear filters</button>}</div>
      <Load q={q}>{(d) => <>{d.items.length ? <IncidentTable items={d.items} sort={{ by: sort, order, set: (by) => set({ sort: by, order: by === sort && order === "desc" ? "asc" : "desc" }) }} /> : <Empty title={filtered ? "No incidents match these filters" : "No incidents yet"}>{filtered ? <button className="btn" onClick={() => setP({})}>Clear filters</button> : <StartHere />}</Empty>}
        <Pager page={page} size={20} total={d.total} onPage={(n) => setP((old) => { const x = new URLSearchParams(old); x.set("page", String(n)); return x; })} /></>}</Load></section></>;
}
