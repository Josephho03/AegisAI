import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Asset, Overview as Data, Paged } from "../api/types";
import { useLab, useLive } from "../app/session";
import { Briefing } from "../components/Briefing";
import { Bars, Figure, Legend, TrendChart } from "../components/charts";
import { Dial } from "../components/Dial";
import { Count } from "../components/motion";
import { StartHere } from "../components/Spaces";
import { IncidentTable } from "../components/IncidentTable";
import { Empty, Load, Segmented } from "../components/ui";
import { Command } from "../range/Command";
import { dateTime, duration, percent, readable, time } from "../utils/format";

type Range = "24h" | "7d" | "30d";

export default function Overview() {
  const [params, setParams] = useSearchParams();
  const range = (params.get("range") ?? "24h") as Range;
  const q = useQuery({ queryKey: ["overview", range], queryFn: () => api<Data>(`/overview?range=${range}`), refetchInterval: 30_000 });
  const { last } = useLive(), lab = useLab(), [ring, setRing] = useState<string>();
  const assets = useQuery({ queryKey: ["assets", "dial"], queryFn: () => api<Paged<Asset>>("/assets?size=24") });
  const off = (assets.data?.items ?? []).filter((a) => a.health === "degraded" || a.health === "unhealthy"), suspended = off.length === 1 && off[0]!.id === "asset-identity";
  const format = (iso: string) => (range === "24h" ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }) : new Date(iso).toLocaleDateString([], { month: "short", day: "numeric" }));
  useEffect(() => { document.title = "Overview · AegisAI"; }, []);
  const head = <><h1>Overview</h1><span className="small muted">{lab ? "Pretend company, synthetic background" : "Your own systems"}{q.data && `. Updated ${time(q.data.generated_at)}`}</span><span className="grow" /><Segmented label="Time range" value={range} onChange={(r) => setParams({ range: r })} options={[{ id: "24h", label: "24 hours" }, { id: "7d", label: "7 days" }, { id: "30d", label: "30 days" }]} /></>;
  if (!q.data) return <><header className="pagehead">{head}</header><Load q={q} height={640}>{() => null}</Load></>;
  return <Load q={q} height={640}>{(d) => { const none = !lab && d.kpis.assets === 0, first = d.priority[0]; return <>
    <Command d={d} range={range} head={head} say={<><p className="say">{none ? "Nothing is connected yet." : d.mystery && !d.kpis.active ? "Somebody got in. The detectors were told to say nothing." : d.kpis.active ? `${d.kpis.active} ${d.kpis.active === 1 ? "incident needs" : "incidents need"} you.` : d.kpis.assets_unhealthy ? (suspended ? "Every incident is closed. One account stays suspended." : "No open incidents, but something is out of place.") : d.kpis.assets_unknown ? "No incidents, but part of the picture is missing." : "All quiet. Everything is as approved."}</p>
        <p className="muted">{none ? "Connect a computer or a GitHub repository to start watching something real." : first ? `Start with ${first.ref}: ${first.title}.` : d.mystery ? "A mystery is waiting in the lab. Read the log and find out what happened." : d.kpis.assets_unknown ? `${d.kpis.assets_unknown} of ${d.kpis.assets} not reporting, or not approved yet.` : suspended ? "A repair suspended it on purpose. Reset the lab to start fresh." : d.kpis.assets_unhealthy && off.length ? `Not in the approved state: ${off.map((a) => a.name).join(", ")}.` : lab ? "Click a building, or set off a safe attack and watch it here." : "AegisAI reports here as soon as something changes."}</p>
        <div className="row">{first ? <Link className="btn primary" to={`/incidents/${first.id}`}>Open {first.ref}</Link> : d.mystery ? <Link className="btn primary" to="/lab?view=mystery">Solve the mystery</Link> : lab ? <Link className="btn primary" to="/lab">Go to the attack range</Link> : <Link className="btn primary" to="/systems">Go to My systems</Link>}<Link className="btn" to="/wall">Open the live wall</Link></div></>}
      dial={<><Dial active={ring} onPick={setRing} points={(assets.data?.items ?? []).map((a) => ({ id: a.id, label: a.name, health: a.health }))} rings={d.lifecycle.slice(1).map((s) => ({ id: s.stage, label: s.label.toLowerCase(), value: s.count, of: d.lifecycle[0]?.count ?? 0 }))}><text x="200" y="208" fontSize="46">{d.kpis.active}</text><text className="sub" x="200" y="230">active</text></Dial>
        <nav className="stages" aria-label="Defense lifecycle"><ul>{d.lifecycle.map((s) => <li key={s.stage}><Link to={s.stage === "detected" ? "/incidents" : `/incidents?stage=${s.stage}`} onPointerEnter={() => setRing(s.stage)} onPointerLeave={() => setRing(undefined)} onFocus={() => setRing(s.stage)} onBlur={() => setRing(undefined)}><span>{s.label}</span><b><Count value={s.count} /></b></Link></li>)}</ul></nav></>} />
    <div className="grid under">
      <Link to="/assets" className="card kpi c3"><span className="muted">Monitored assets</span><b><Count value={d.kpis.assets} /></b><span className="small faint">{d.kpis.assets_unhealthy ? `${d.kpis.assets_unhealthy} not in approved state` : d.kpis.assets_unknown ? `${d.kpis.assets_unknown} unknown: offline or not approved` : "All in approved state"}</span></Link>
      <Link to="/incidents?status=active" className="card kpi c3"><span className="muted">Active incidents</span><b><Count value={d.kpis.active} /></b><span className="small faint">{d.kpis.active_high} high or critical</span></Link>
      <div className="card kpi c3"><span className="muted">Mean time to containment</span><b>{duration(d.kpis.mttc_seconds)}</b><span className="small faint">{d.kpis.mttc_n ? `Incident opened to first verified action, n\u00a0=\u00a0${d.kpis.mttc_n}` : "No contained incidents in this period"}</span></div>
      <Link to="/incidents?stage=verified" className="card kpi c3"><span className="muted">Verified recovery rate</span><b>{percent(d.kpis.recovery_rate)}</b><span className="small faint">{d.kpis.recovery_n ? `Of ${d.kpis.recovery_n} closed or acted on; every check must pass` : "No finished incidents in this period"}</span></Link>
      <div className="stack c8 even">
  <Figure title="Telemetry" legend={<Legend items={[{ label: "Events", color: "var(--chart-1)" }, { label: "Failures and denials", color: "var(--chart-2)" }]} />} head={["From", "Events", "Failures and denials", "Incidents"]} rows={d.series.map((b) => [dateTime(b.t), b.events, b.signals, b.incidents])}><TrendChart data={d.series} format={format} /></Figure>
  <section className="card flush"><div className="cardhead"><h2>Needs attention</h2><Link to="/incidents?status=active" className="small">All active</Link></div>{d.priority.length ? <IncidentTable items={d.priority} compact /> : <Empty title="No active incidents"><StartHere /></Empty>}</section>
      </div>
      <div className="stack c4 even">
        <Briefing lines={d.briefing.lines} source={d.briefing.source} />
        <section className="card"><h2 style={{ marginBottom: 12 }}>Active by severity</h2><Bars rows={["critical", "high", "medium", "low"].map((s) => ({ label: s.charAt(0).toUpperCase() + s.slice(1), value: d.severity[s] ?? 0 }))} max={Math.max(1, ...Object.values(d.severity))} format={String} /></section>
  <section className="card"><div className="cardhead"><h2>Activity</h2><Link to="/audit" className="small">Audit log</Link></div>
        {d.activity.length ? <ol className="stack s">{d.activity.slice(0, 5).map((a) => <li key={a.id} className={a.id === last?.id ? "fresh" : ""}><div className="row between start" style={{ flexWrap: "nowrap" }}>{a.incident_id ? <Link to={`/incidents/${a.incident_id}`} style={{ color: "var(--text)" }}>{readable(a.message)}</Link> : <span>{readable(a.message)}</span>}<time className="small faint nowrap" dateTime={a.at}>{time(a.at)}</time></div></li>)}</ol> : <Empty title="Nothing has happened yet"><StartHere /></Empty>}</section>
      </div>
    </div></>; }}</Load>;
}
