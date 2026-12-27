import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, post, query } from "../api/client";
import type { Asset, AssetDetail, Paged } from "../api/types";
import { useCan, useLab } from "../app/session";
import { useAct } from "../components/ActionCard";
import { EventTimeline } from "../components/Evidence";
import { IncidentTable } from "../components/IncidentTable";
import { Chip, Empty, Load, Modal, Notice, PageHead, Pager, Severity, Status } from "../components/ui";
import { age, dateTime, sentence, short } from "../utils/format";

const LEVELS = ["low", "medium", "high", "critical"];

export function Assets() {
  const [p, setP] = useSearchParams(), go = useNavigate(), admin = useCan("admin"), lab = useLab(), [adding, setAdding] = useState(false);
  const f = { q: p.get("q") ?? "", health: p.get("health") ?? "", criticality: p.get("criticality") ?? "" }, page = Number(p.get("page")) || 1;
  const set = (k: string, v: string) => setP((o) => { const n = new URLSearchParams(o); if (k !== "page") n.delete("page"); if (v) n.set(k, v); else n.delete(k); return n; }, { replace: true });
  const q = useQuery({ queryKey: ["assets", f, page], queryFn: () => api<Paged<Asset>>(`/assets${query({ ...f, page, size: 25 })}`), placeholderData: keepPreviousData });
  return <><PageHead title="Assets" actions={admin && lab && <button className="btn" onClick={() => setAdding(true)}>Add asset</button>}>{lab ? "Only lab assets can be targeted by a response. Anything you add is inventory only." : "Real computers and repositories, added under My systems."}</PageHead>
    <section className="card flush"><div className="filters pad"><div className="search"><Search size={16} aria-hidden /><input aria-label="Filter by name or owner" placeholder="Name or owner" value={f.q} onChange={(e) => set("q", e.target.value)} /></div>
      <select className="input" aria-label="Health" value={f.health} onChange={(e) => set("health", e.target.value)}><option value="">Any health</option>{["healthy", "degraded", "unhealthy", "unknown"].map((h) => <option key={h} value={h}>{sentence(h)}</option>)}</select><select className="input" aria-label="Criticality" value={f.criticality} onChange={(e) => set("criticality", e.target.value)}><option value="">Any criticality</option>{LEVELS.map((h) => <option key={h} value={h}>{sentence(h)}</option>)}</select></div>
      <Load q={q}>{(d) => <>{d.items.length ? <div className="tablewrap"><table className="stackable"><thead><tr><th>Asset</th><th>Health</th><th>Criticality</th><th>Owner</th><th>Environment</th><th className="num">Active incidents</th><th>Last seen</th></tr></thead><tbody>{d.items.map((a) => <tr key={a.id} className="click" onClick={() => go(`/assets/${a.id}`)}><td><Link className="title" to={`/assets/${a.id}`}>{a.name}</Link><div className="small faint">{sentence(a.asset_type)}</div></td><td data-l="Health"><Status value={a.health} /></td><td data-l="Criticality"><Severity level={a.criticality} /></td><td data-l="Owner">{a.owner}</td><td data-l="Environment"><Chip>{sentence(a.environment)}</Chip></td><td data-l="Active incidents" className="num">{a.active_incidents}</td><td data-l="Last seen">{a.last_seen ? `${age(a.last_seen)} ago` : "Never"}</td></tr>)}</tbody></table></div> : (f.q || f.health || f.criticality ? <Empty title="No assets match"><button className="btn" onClick={() => setP({})}>Clear filters</button></Empty> : <Empty title="No assets yet">Connect something real under <Link to="/systems">My systems</Link>.</Empty>)}<Pager page={page} size={25} total={d.total} onPage={(n) => set("page", String(n))} /></>}</Load></section>
    {adding && <AssetForm onClose={() => setAdding(false)} />}</>;
}

function AssetForm({ asset, onClose }: { asset?: AssetDetail; onClose: () => void }) {
  const act = useAct(asset ? "Asset updated." : "Asset added to the inventory.");
  return <Modal title={asset ? `Edit ${asset.name}` : "Add asset"} onClose={onClose}><form style={{ padding: 0 }} onSubmit={(e) => {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    const body = { ...d, tags: (d.tags ?? "").split(",").map((t) => t.trim()).filter(Boolean) };
    act.mutate(() => (asset ? api(`/assets/${asset.id}`, { method: "PATCH", body }) : post("/assets", body)), { onSuccess: onClose });
  }}>{!asset && <><label className="field"><span>Name</span><input className="input" name="name" required maxLength={100} /></label><label className="field"><span>Type</span><input className="input" name="asset_type" required maxLength={60} /></label></>}
    <label className="field"><span>Owner</span><input className="input" name="owner" required maxLength={100} defaultValue={asset?.owner} /></label><label className="field"><span>Criticality</span><select className="input" name="criticality" defaultValue={asset?.criticality ?? "medium"}>{LEVELS.map((l) => <option key={l} value={l}>{sentence(l)}</option>)}</select></label>
    <label className="field"><span>Tags, separated by commas</span><input className="input" name="tags" defaultValue={asset?.tags.join(", ")} /></label><label className="field"><span>Description</span><textarea className="input" name="description" maxLength={1000} defaultValue={asset?.description} /></label>
    <div className="row" style={{ justifyContent: "flex-end" }}><button type="button" className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" disabled={act.isPending}>Save asset</button></div></form></Modal>;
}

export function AssetPage() {
  const { id = "" } = useParams(), can = useCan("investigate"), [edit, setEdit] = useState(false);
  const q = useQuery({ queryKey: ["asset", id], queryFn: () => api<AssetDetail>(`/assets/${id}`) });
  return <Load q={q} height={480}>{(a) => <><PageHead title={a.name} actions={can && <button className="btn" onClick={() => setEdit(true)}>Edit details</button>}>{a.description}</PageHead>
    <div className="row" style={{ marginBottom: 20 }}><Status value={a.health} /><Severity level={a.criticality} /><Chip>{sentence(a.environment)}</Chip>{a.tags.map((t) => <Chip key={t}>{t}</Chip>)}</div>
    <div className="grid"><div className="stack c7">{["host", "github"].includes(a.environment) && <Notice>See its files, settings and connection under <Link to="/systems">My systems</Link>.</Notice>}{a.lab_error && <Notice tone="warn">Live state is unavailable. {a.lab_error}</Notice>}
      {a.baselines.length > 0 && <section className="card flush"><div className="cardhead"><h2>Live state against approved baseline</h2></div><div className="tablewrap"><table className="stackable"><thead><tr><th>File</th><th>Approved hash</th><th>Live hash</th><th>Result</th></tr></thead><tbody>{a.baselines.map((b) => <tr key={b.baseline_id}><td>{b.file}<div className="small faint">Version {b.version}, approved by {b.approved_by}</div></td><td data-l="Approved" className="mono">{short(b.approved_hash)}</td><td data-l="Live" className="mono">{short(b.live_hash)}</td><td data-l="Result">{b.matches ? <Chip tone="good">Matches</Chip> : <Chip tone="bad">Differs</Chip>}</td></tr>)}</tbody></table></div></section>}
      <section className="card flush"><div className="cardhead"><h2>Incidents</h2></div>{a.incidents.length ? <IncidentTable items={a.incidents} compact /> : <Empty title="No incidents on this asset" />}</section>
      <section className="card"><h2 style={{ marginBottom: 14 }}>Recent events</h2><EventTimeline events={a.events} /></section></div>
      <div className="stack c5"><section className="card stack"><h2>Details</h2><dl className="meta"><dt>Type</dt><dd>{sentence(a.asset_type)}</dd><dt>Owner</dt><dd>{a.owner}</dd><dt>Last seen</dt><dd>{a.last_seen ? dateTime(a.last_seen) : "Never"}</dd><dt>Id</dt><dd className="mono">{a.id}</dd></dl></section>
        <section className="card stack"><h2>Identities</h2>{a.identities.length ? <ul className="stack s">{a.identities.map((p) => <li key={p.id} className="row between"><span>{p.name}<br /><span className="small faint mono">{p.id}</span></span><Status value={p.status} /></li>)}</ul> : <p className="muted">None seen in recent events.</p>}</section></div></div>
    {edit && <AssetForm asset={a} onClose={() => setEdit(false)} />}</>}</Load>;
}
