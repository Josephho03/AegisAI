import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Overview as Data } from "../api/types";
import { useLive } from "../app/session";
import { Bars, Figure, Legend, TrendChart } from "../components/charts";
import { IncidentTable } from "../components/IncidentTable";
import { Empty, Load, PageHead, Segmented } from "../components/ui";
import { dateTime, duration, percent, readable, time } from "../utils/format";

type Range = "24h" | "7d" | "30d";

export default function Overview() {
  const [params, setParams] = useSearchParams();
  const range = (params.get("range") ?? "24h") as Range;
  const q = useQuery({ queryKey: ["overview", range], queryFn: () => api<Data>(`/overview?range=${range}`), refetchInterval: 30_000 });
  const { last } = useLive();
  const format = (iso: string) => (range === "24h" ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) : new Date(iso).toLocaleDateString([], { month: "short", day: "numeric" }));
  return <><PageHead title="Overview" actions={<Segmented label="Time range" value={range} onChange={(r) => setParams({ range: r })} options={[{ id: "24h", label: "24 hours" }, { id: "7d", label: "7 days" }, { id: "30d", label: "30 days" }]} />}>Isolated lab data. Background activity is synthetic; incidents come from lab runs.{q.data && ` Updated ${time(q.data.generated_at)}.`}</PageHead>
    <Load q={q} height={640}>{(d) => <div className="grid">
      <Link to="/assets" className="card kpi c3"><span className="muted">Monitored assets</span><b>{d.kpis.assets}</b><span className="small faint">{d.kpis.assets_unhealthy ? `${d.kpis.assets_unhealthy} not in approved state` : "All in approved state"}</span></Link>
      <Link to="/incidents?status=active" className="card kpi c3"><span className="muted">Active incidents</span><b>{d.kpis.active}</b><span className="small faint">{d.kpis.active_high} high or critical</span></Link>
      <div className="card kpi c3"><span className="muted">Mean time to containment</span><b>{duration(d.kpis.mttc_seconds)}</b><span className="small faint">{d.kpis.mttc_n ? `Incident opened to first verified action, n\u00a0=\u00a0${d.kpis.mttc_n}` : "No contained incidents in this period"}</span></div>
      <Link to="/incidents?stage=verified" className="card kpi c3"><span className="muted">Verified recovery rate</span><b>{percent(d.kpis.recovery_rate)}</b><span className="small faint">{d.kpis.recovery_n ? `Of ${d.kpis.recovery_n} closed or acted on; every check must pass` : "No finished incidents in this period"}</span></Link>
      <section className="card flush c12"><div className="cardhead"><h2>Defense lifecycle</h2><span className="small faint">Incidents opened in this period that reached each stage</span></div><div className="funnel" style={{ marginTop: 12, borderTop: "1px solid var(--border)" }}>{d.lifecycle.map((s) => <Link key={s.stage} to={s.stage === "detected" ? "/incidents" : `/incidents?stage=${s.stage}`}><b>{s.count}</b><span className="muted">{s.label}</span></Link>)}</div></section>
      <div className="stack c8 even">
  <Figure title="Telemetry" legend={<Legend items={[{ label: "Events", color: "var(--chart-1)" }, { label: "Failures and denials", color: "var(--chart-2)" }]} />} head={["From", "Events", "Failures and denials", "Incidents"]} rows={d.series.map((b) => [dateTime(b.t), b.events, b.signals, b.incidents])}><TrendChart data={d.series} format={format} /></Figure>
  <section className="card flush"><div className="cardhead"><h2>Needs attention</h2><Link to="/incidents?status=active" className="small">All active</Link></div>{d.priority.length ? <IncidentTable items={d.priority} compact /> : <Empty title="No active incidents">Start one safely from the <Link to="/lab">Defense lab</Link>.</Empty>}</section>
      </div>
      <div className="stack c4 even">
  <section className="card"><h2 style={{ marginBottom: 12 }}>Briefing</h2>{d.briefing.lines.length ? <ul className="stack s">{d.briefing.lines.map((l, i) => <li key={i} className="observed">{l.incident_id ? <Link to={`/incidents/${l.incident_id}`}>{l.text}</Link> : l.asset_id ? <Link to={`/assets/${l.asset_id}`}>{l.text}</Link> : l.text}</li>)}</ul> : <p className="muted">Nothing needs explaining right now.</p>}<p className="small faint" style={{ marginTop: 12 }}>{d.briefing.source}</p></section>
        <section className="card"><h2 style={{ marginBottom: 12 }}>Active by severity</h2><Bars rows={["critical", "high", "medium", "low"].map((s) => ({ label: s.charAt(0).toUpperCase() + s.slice(1), value: d.severity[s] ?? 0 }))} max={Math.max(1, ...Object.values(d.severity))} format={String} /></section>
  <section className="card"><div className="cardhead"><h2>Activity</h2><Link to="/audit" className="small">Audit log</Link></div>
        {d.activity.length ? <ol className="stack s">{d.activity.slice(0, 5).map((a) => <li key={a.id} className={a.id === last?.id ? "fresh" : ""}><div className="row between start" style={{ flexWrap: "nowrap" }}>{a.incident_id ? <Link to={`/incidents/${a.incident_id}`} style={{ color: "var(--text)" }}>{readable(a.message)}</Link> : <span>{readable(a.message)}</span>}<time className="small faint nowrap" dateTime={a.at}>{time(a.at)}</time></div></li>)}</ol> : <Empty title="Nothing has happened yet"><Link to="/lab">Run a lab scenario</Link> to see the pipeline work.</Empty>}</section>
      </div>
    </div>}</Load></>;
}
