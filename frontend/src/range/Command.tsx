import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Crosshair, FastForward, Pause, Play, Swords, X } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Ev, Overview, SceneData } from "../api/types";
import { useLab } from "../app/session";
import { still } from "../components/motion";
import { Segmented, Severity, Status } from "../components/ui";
import { age, plural, sentence } from "../utils/format";
import { arrange, COMPANY, MOST, Scene, type Site } from "./engine";
import { say as told } from "./say";
import { Stage, type Inset, type Label } from "./Stage";
import { kindOf, standing, useTimeMachine } from "./timeline";

const INSET: Inset = { left: 360, right: 330, top: 58, bottom: 118 }, SMALL: Inset = { left: 0, right: 0, top: 50, bottom: 42 };
const PRACTICE: Record<string, [string, string]> = { "asset-identity": ["LAB-07", "Password spraying"], "asset-portal": ["LAB-02", "Configuration drift"], "asset-documents": ["LAB-06", "Ransomware"], "asset-helpdesk": ["LAB-04", "Hijacked AI analyst"], "asset-checkout": ["LAB-11", "Card skimmer"] };
const asEvent = (e: SceneData["events"][number]) => ({ id: e.id, timestamp: e.at, asset_id: e.asset, identity_id: e.identity, event_type: e.type, action: e.action, outcome: e.outcome, fields: e.fields }) as unknown as Ev;
const RECAP = "aegis-recap";

/** Everything that is watched, as one picture that can be turned, clicked and played back.
 *  It draws recorded events and incidents only. In the lab it is the pretend company; on the other side, your own systems. */
export function Command({ d, range, head, say, dial }: { d: Overview; range: string; head: ReactNode; say: ReactNode; dial: ReactNode }) {
  const lab = useLab(), q = useQuery({ queryKey: ["scene", range], queryFn: () => api<SceneData>(`/scene?range=${range}`), refetchInterval: 30_000 }), data = q.data;
  const names = data?.systems.map((s) => `${s.id}|${s.type}`).join(",") ?? "", [picked, setPicked] = useState(""), [scene] = useState(() => new Scene(lab ? COMPANY : [], lab));
  const sites = useMemo((): Site[] => (lab ? COMPANY : arrange(names.split(",").filter(Boolean).map((x) => { const [id = "", type = ""] = x.split("|"); return { id, kind: kindOf(type) }; }))), [lab, names]);
  useEffect(() => { scene.place(sites); }, [scene, sites]);
  const m = useTimeMachine(scene, data), stand = useMemo(() => (data ? standing(data, m.t) : new Map<string, never>()) as ReturnType<typeof standing>, [data, m.t]);
  useEffect(() => { for (const s of sites) scene.look(s.id, stand.get(s.id)?.look ?? "calm"); scene.attack(m.t !== null && [...stand.values()].some((x) => x.look === "hit")); }, [scene, sites, stand, m.t]);
  useEffect(() => { scene.focus(picked && picked !== "staff" ? picked : null, true); }, [scene, picked]);
  // Once in a browser session the picture opens by playing what happened. Anyone who prefers less motion starts at the end.
  const ready = !!data?.events.length, { start } = m;
  useEffect(() => { try { if (!ready || still() || sessionStorage.getItem(RECAP)) return; sessionStorage.setItem(RECAP, "1"); } catch { return; } start(); }, [ready]); // eslint-disable-line react-hooks/exhaustive-deps
  const sys = (id: string) => data?.systems.find((s) => s.id === id), past = m.t !== null, notes = (id: string): [string, Label["tone"]] => { const s = stand.get(id), h = sys(id)?.health; return s?.look === "hit" ? [s.incident!.title.length > 30 ? "Incident open" : s.incident!.title, "bad"] : s?.look === "safe" ? ["Repair proven", "good"] : past ? ["Quiet", ""] : h === "healthy" ? ["As approved", ""] : h === "degraded" || h === "unhealthy" ? ["Not as approved", "warn"] : ["Not reporting", "warn"]; };
  const shown = sites.filter((s) => sys(s.id)), rest = (data?.systems.length ?? 0) - (lab ? shown.length : Math.min(data?.systems.length ?? 0, MOST)), hostile = data?.events.filter((e) => e.hostile).length ?? 0;
  const labels: Label[] = [...shown.map((s): Label => { const [note, tone] = notes(s.id), name = sys(s.id)!.name; return { id: s.id, name: name.length > 24 ? `${name.slice(0, 23)}…` : name, note, tone }; }), { id: "core", name: "AegisAI", note: m.playing ? "Replaying" : past ? "Looking back" : "Watching", tone: "brass" }, { id: "intruder", name: "Outside", note: past && [...stand.values()].some((x) => x.look === "hit") ? "Attack under way" : "Anyone", tone: past && [...stand.values()].some((x) => x.look === "hit") ? "bad" : "" }, ...(lab ? [{ id: "staff", name: "Staff", note: "Normal work", tone: "" } as Label] : [])];
  return <section className="range command" aria-label="How things stand"><Stage scene={scene} labels={labels} picked={picked} onPick={setPicked} inset={INSET} narrow={SMALL} wide={1180} />
    <header className="r-head">{head}<button className="btn ghost sm" onClick={() => { scene.recentre(); setPicked(""); }}><Crosshair size={15} aria-hidden />Reset view</button></header>
    <div className="c-say">{say}</div>
    <aside className="c-side panel" aria-label={picked ? "Selected system" : "Defense lifecycle"}>{picked ? <Card id={picked} data={data} t={m.t} hostile={hostile} denied={d.kpis.denied_actions} lab={lab} onClose={() => setPicked("")} /> : dial}</aside>
    <Machine d={d} data={data} m={m} rest={rest} /></section>;
}

function Card({ id, data, t, hostile, denied, lab, onClose }: { id: string; data?: SceneData; t: number | null; hostile: number; denied: number; lab: boolean; onClose: () => void }) {
  const s = data?.systems.find((x) => x.id === id), open = data?.incidents.filter((i) => i.assets.includes(id) && !i.to) ?? [], mine = (data?.events ?? []).filter((e) => e.asset === id && (t === null || Date.parse(e.at) <= t)).slice(-4).reverse(), attack = lab ? PRACTICE[id] : undefined;
  const title = s?.name ?? { core: "AegisAI", intruder: "Outside", staff: "Staff" }[id] ?? "";
  return <div className="stack c-card" key={id}><div className="row between start" style={{ flexWrap: "nowrap" }}><h2 className="break">{title}</h2><button className="btn ghost icon sm" aria-label="Close" onClick={onClose}><X size={16} /></button></div>
    {s ? <><div className="row tight"><Status value={s.health} /><Severity level={s.criticality} /></div><p className="small muted">{sentence(s.type)}{s.last_seen && `, last seen ${age(s.last_seen)} ago`}</p>
      {open.map((i) => <Link key={i.id} className="c-incident" to={`/incidents/${i.id}`}><span className="mono">{i.ref}</span> {i.title}<ArrowUpRight size={14} aria-hidden /></Link>)}
      <div className="stack s"><h3>{t === null ? "Latest here" : "Up to this moment"}</h3>{mine.length ? <ul className="stack s small">{mine.map((e) => <li key={e.id} className={e.hostile ? "no" : "muted"}>{told(asEvent(e), (x) => (x === e.identity ? e.who : x) || "Someone").text}</li>)}</ul> : <p className="small muted">Nothing recorded.</p>}</div>
      <div className="row tight"><Link className="btn sm" to={`/assets/${id}`}>Open its page</Link>{attack && <Link className="btn sm hostile" to={`/lab?attack=${attack[0]}`}><Swords size={14} aria-hidden />Practice: {attack[1].toLowerCase()}</Link>}</div></>
      : id === "core" ? <><p className="muted">Reads what every system reports, explains what looks wrong, and repairs only what a person approved.</p><p className="small muted">{plural(denied, "request")} refused by the policy gateway in this period.</p><Link className="btn sm" to="/audit">See everything it did</Link></>
        : id === "intruder" ? <><p className="muted">{hostile ? `${plural(hostile, "recorded event")} in this period ${hostile === 1 ? "was" : "were"} refused, changed something, or belonged to an alert.` : "Nothing suspicious was recorded in this period."}</p><Link className="btn sm" to="/hunt">Search the events</Link></> : <p className="muted">Ordinary work by the people of the pretend company. It is synthetic.</p>}</div>;
}

/** The timeline: how much happened, when incidents opened, and a handle to go to any moment. */
function Machine({ d, data, m, rest }: { d: Overview; data?: SceneData; m: ReturnType<typeof useTimeMachine>; rest: number }) {
  if (!data) return null;
  const from = Date.parse(data.from), to = Date.parse(data.to), at = m.t ?? to, x = (t: number) => ((Math.max(from, t) - from) / (to - from)) * 100, peak = Math.max(1, ...d.series.map((b) => b.events)), label = m.t === null ? "Now" : `${new Date(at).toLocaleDateString([], { weekday: "short" })} ${new Date(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })}`;
  return <div className="machine panel"><button className="btn icon" aria-label={m.playing ? "Pause" : "Play what happened"} title={m.playing ? "Pause" : "Play what happened"} disabled={!data.events.length} onClick={() => (m.playing ? m.pause() : m.start())}>{m.playing ? <Pause size={17} /> : <Play size={17} />}</button>
    <div className="m-track"><div className="m-bars" aria-hidden>{d.series.map((b) => <i key={b.t} style={{ height: `${b.events ? 10 + (b.events / peak) * 90 : 3}%` }} className={Date.parse(b.t) <= at ? "on" : ""}><u style={{ height: `${b.events ? (b.signals / b.events) * 100 : 0}%` }} /></i>)}</div>
      {data.incidents.map((i) => <s key={i.id} aria-hidden className={i.resolved ? "good" : i.to ? "" : "bad"} style={{ left: `${x(Date.parse(i.from))}%`, width: `${Math.max(0.35, x(i.to ? Date.parse(i.to) : to) - x(Date.parse(i.from)))}%` }} />)}
      <b aria-hidden style={{ left: `${x(at)}%` }} /><input type="range" min={from} max={to} step={Math.round((to - from) / 480)} value={at} aria-label="Moment to look at" aria-valuetext={label} onPointerDown={m.pause} onKeyDown={(e) => { if (e.key !== "Tab") m.pause(); }} onChange={(e) => m.seek(Number(e.target.value))} /></div>
    <div className="m-when"><b className="mono">{label}</b><span className="small faint">{m.t === null ? `${plural(data.total, "event")} in ${to - from > 90_000_000 ? plural(Math.round((to - from) / 86_400_000), "day") : "24 hours"}` : `${plural(data.events.filter((e) => Date.parse(e.at) <= at).length, "event")} drawn so far`}{rest > 0 && `, ${rest} more not drawn`}</span></div>
    {m.t === null ? <Segmented label="Speed" value={m.speed} onChange={m.setSpeed} options={[{ id: "1", label: "1×" }, { id: "3", label: "3×" }]} /> : <button className="btn sm" onClick={m.now}><FastForward size={14} aria-hidden />Back to now</button>}</div>;
}
