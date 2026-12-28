import { useQuery } from "@tanstack/react-query";
import { Maximize, Pause, Play, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import { asset, DEMO } from "../app/demo";
import type { IncidentRow, Technique } from "../api/types";
import { useCan, useLab, useLive } from "../app/session";
import { useAct } from "../components/ActionCard";
import { still } from "../components/motion";
import { Empty, Load, Notice, Segmented, Severity } from "../components/ui";
import { play as sound } from "../range/sound";
import { Radar, type Outcome } from "../range/radar";
import { duration, sentence, time, words } from "../utils/format";

type Feed = { id: string; at: string; type: string; action: string; outcome: string; asset_id: string; asset: string; who: string; source: string };
type Data = { now: string; minutes: { events: number; signals: number }[]; sources: { source: string; failures: number; accounts: number; last: string }[]; assets: { id: string; name: string; health: string; type: string; active: number }[]; incidents: IncidentRow[]; techniques: (Technique & { count: number })[]; detections: { id: string; title: string; detector: string; asset: string; at: string }[]; events: Feed[] };
type Sign = { t: number; source: string; user: string; ok: boolean; alarm: string };
type Replay = { ready: boolean; logs: Record<string, { events: Sign[]; seconds: number }>; source: string; rule_failures: number; limitations: string; measured_at: string };

/** Keeps a canvas the size of its box and draws the instrument on it. */
function Instrument({ radar, label }: { radar: Radar; label: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const node = ref.current!, g = node.getContext("2d");
    if (!g) return;
    radar.still = still();
    let frame = 0, last = performance.now(), w = 0, h = 0;
    const size = new ResizeObserver(() => { const r = node.parentElement!.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); w = r.width; h = r.height; node.width = w * d; node.height = h * d; g.setTransform(d, 0, 0, d, 0, 0); });
    const paint = (now: number) => { if (!document.hidden) { radar.step(Math.min(0.05, (now - last) / 1000)); radar.draw(g, w, h); } last = now; if (!radar.still) frame = requestAnimationFrame(paint); };
    size.observe(node.parentElement!); frame = requestAnimationFrame(paint);
    const slow = radar.still ? setInterval(() => paint(performance.now()), 500) : undefined;
    return () => { cancelAnimationFrame(frame); clearInterval(slow); size.disconnect(); };
  }, [radar]);
  return <div className="w-dial"><canvas ref={ref} role="img" aria-label={label} /></div>;
}

function Clock() {
  const [now, set] = useState(() => new Date());
  useEffect(() => { const t = setInterval(() => set(new Date()), 1000); return () => clearInterval(t); }, []);
  return <time className="w-clock" dateTime={now.toISOString()}>{now.toLocaleTimeString([], { hour12: false })}</time>;
}

function Pulse({ minutes }: { minutes: Data["minutes"] }) {
  const max = Math.max(4, ...minutes.map((m) => m.events)), total = minutes.reduce((n, m) => n + m.events, 0), bad = minutes.reduce((n, m) => n + m.signals, 0);
  return <section className="w-pulse" aria-label="Last hour"><div className="row between"><h2>Last 60 minutes</h2><span className="muted"><b className="mono">{total}</b> events, <b className="mono no">{bad}</b> refused or mismatched</span></div>
    <div className="bars" role="img" aria-label={`${total} events in the last hour, ${bad} refused or mismatched`}>{minutes.map((m, i) => <i key={i} title={`${59 - i} min ago: ${m.events} events, ${m.signals} refused or mismatched`} style={{ height: `${Math.max(m.events ? 5 : 1.5, (m.events / max) * 100)}%` }}><b style={{ height: m.events ? `${(m.signals / m.events) * 100}%` : 0 }} /></i>)}</div></section>;
}

function Now({ d }: { d: Data }) {
  const [radar] = useState(() => new Radar()), seen = useRef(new Set<string>()), lab = useLab(), first = useRef(true), [past, setPast] = useState(true);
  useEffect(() => {
    radar.bodies = d.assets.map((a) => ({ id: a.id, name: a.name, tone: a.active || a.health === "degraded" || a.health === "compromised" ? "bad" : a.health === "healthy" ? "calm" : "unknown" }));
    radar.center = { value: String(d.incidents.length), label: d.incidents.length === 1 ? "open incident" : "open incidents" };
    const fresh = d.events.filter((e) => !seen.current.has(e.id)).reverse(), gap = first.current ? 130 : Math.min(400, 4500 / Math.max(1, fresh.length));
    const timers = fresh.map((e, i) => { seen.current.add(e.id); return setTimeout(() => { const kind: Outcome = e.outcome === "success" || e.outcome === "match" ? "ok" : e.outcome === "mismatch" ? "alarm" : "refused"; radar.hit(e.source.includes("device") || !e.source ? e.who || e.asset : e.source, e.asset_id, kind); if (kind !== "ok" && !first.current) sound("hostile"); }, i * gap); });
    if (first.current) timers.push(setTimeout(() => { first.current = false; setPast(false); }, fresh.length * gap + 900));
    void timers; // they finish by themselves; a new answer must not cancel the sparks of the last one
  }, [d, radar]);
  const bad = d.incidents.length > 0;
  return <><aside className="w-left"><section><h2>{lab || !d.sources.length ? "Refused sign-ins by address" : "Loudest addresses, 24 hours"}</h2>{d.sources.length ? <ol className="w-rank">{d.sources.map((s) => <li key={s.source}><i style={{ width: `${(s.failures / d.sources[0]!.failures) * 100}%` }} /><span className="mono">{s.source}</span><b>{s.failures}</b><small>{s.accounts} account{s.accounts === 1 ? "" : "s"} tried</small></li>)}</ol> : <p className="muted">{lab ? "The lab has no network, so its events carry a person instead of an address." : "No address has failed to sign in during the last 24 hours."}</p>}</section>
    <section><h2>Techniques seen, 24 hours</h2>{d.techniques.length ? <ul className="w-tech">{d.techniques.map((t) => <li key={t.id}><a className="tech" href={t.url} target="_blank" rel="noreferrer">{t.id}</a><span>{t.name}</span><b className="mono">{t.count}</b></li>)}</ul> : <p className="muted">None. Nothing matched a detector.</p>}</section></aside>
    <Instrument radar={radar} label={`${d.assets.length} systems, ${d.incidents.length} open incidents, ${d.sources.length} addresses with refused sign-ins`} />
    <aside className="w-right"><section><h2>Open incidents</h2>{bad ? <ul className="stack s">{d.incidents.map((i) => <li key={i.id}><Link className="w-inc" to={`/incidents/${i.id}`}><Severity level={i.severity} /><span><b>{i.title}</b><small className="mono">{i.ref}, {sentence(i.status).toLowerCase()}</small></span></Link></li>)}</ul> : <p className="w-quiet">All quiet.</p>}</section>
      <section className="w-feed"><h2>{past ? "Catching up on the last hour" : "Live events"}</h2><ol>{d.events.slice(0, 24).map((e) => <li key={e.id} className={["success", "match"].includes(e.outcome) ? "" : "bad"}><time>{time(e.at)}</time><span>{`${sentence(e.type)}: ${words(e.action)} ${words(e.outcome)}`}{e.who && `, ${e.who}`}<small>{e.asset}</small></span></li>)}</ol>{!d.events.length && <p className="muted">Nothing arrived in the last hour.</p>}</section></aside>
    <Pulse minutes={d.minutes} /></>;
}

function Recorded({ r }: { r: Replay }) {
  const names = Object.keys(r.logs), [name, setName] = useState(names.find((n) => n.startsWith("OpenSSH")) ?? names[0]!), log = r.logs[name]!, [radar] = useState(() => new Radar());
  const [at, setAt] = useState(0), [on, setOn] = useState(true), [speed, setSpeed] = useState("1");
  useEffect(() => { radar.reset(); setAt(0); setOn(true); }, [name, radar]);
  useEffect(() => {
    if (!on || at >= log.events.length) return;
    const gap = at ? log.events[at]!.t - log.events[at - 1]!.t : 1, timer = setTimeout(() => {
      const e = log.events[at]!; radar.hit(e.source, "server", e.alarm ? "alarm" : e.ok ? "ok" : "refused"); if (e.alarm) sound("detect"); setAt(at + 1);
    }, Math.min(620, 45 + gap * 26) / Number(speed));
    return () => clearTimeout(timer);
  }, [at, log, on, radar, speed]);
  const done = log.events.slice(0, at), now = done.at(-1), stats = useMemo(() => {
    const by = new Map<string, { n: number; flagged: number | null; users: Set<string> }>();
    log.events.slice(0, at).forEach((e, i) => { const x = by.get(e.source) ?? { n: 0, flagged: null, users: new Set<string>() }; if (!e.ok) x.n++; x.users.add(e.user); if (e.alarm && x.flagged === null) x.flagged = i; by.set(e.source, x); });
    return by;
  }, [log, at]);
  const rank = [...stats].sort((a, b) => b[1].n - a[1].n), flagged = rank.filter(([, s]) => s.flagged !== null), fails = done.filter((e) => !e.ok).length;
  radar.bodies = [{ id: "server", name, tone: "calm" }]; radar.center = { value: String(fails), label: "refused sign-ins" };
  const alarms = done.map((e, i) => ({ e, i })).filter(({ e }) => e.alarm).reverse();
  return <><aside className="w-left"><section><h2>Addresses in this recording</h2><ol className="w-rank">{rank.slice(0, 11).map(([s, x]) => <li key={s} className={x.flagged !== null ? "bad" : ""}><i style={{ width: `${(x.n / Math.max(1, rank[0]![1].n)) * 100}%` }} /><span className="mono">{s}</span><b>{x.n}</b><small>{x.flagged !== null ? "Flagged as password guessing" : `${x.users.size} account${x.users.size === 1 ? "" : "s"} tried`}</small></li>)}</ol></section></aside>
    <Instrument radar={radar} label={`${name}: ${fails} refused sign-ins from ${rank.length} addresses, ${flagged.length} flagged`} />
    <aside className="w-right"><section><h2>What AegisAI flagged</h2><dl className="w-stats"><div><dt>Refused</dt><dd>{fails}</dd></div><div><dt>Addresses</dt><dd>{rank.length}</dd></div><div><dt>Flagged</dt><dd className="no">{flagged.length}</dd></div></dl>
      {alarms.length ? <ol className="w-alarms">{alarms.slice(0, 7).map(({ e, i }) => <li key={i}><b className="mono">{e.source}</b><span>{sentence(e.alarm)}, {duration(e.t)} into the log</span></li>)}</ol> : <p className="muted">Nothing yet. A source is flagged at {r.rule_failures} failures inside 10 minutes.</p>}</section>
      <section><h2>About this recording</h2><p className="muted small">Real attacks on a real server, recorded by researchers and read here by the sensor's own parser. Nobody is attacking you. Source: {r.source.split(", https")[0]}. The last part of each address is hidden.</p><p className="small faint">{r.limitations}</p></section></aside>
    <section className="w-pulse" aria-label="Playback"><div className="row between"><div className="row"><button className="btn icon sm" aria-label={at >= log.events.length ? "Play again" : on ? "Pause" : "Continue"} onClick={() => { if (at >= log.events.length) { radar.reset(); setAt(0); setOn(true); } else setOn(!on); }}>{on && at < log.events.length ? <Pause size={15} /> : <Play size={15} />}</button><Segmented label="Recording" value={name} onChange={setName} options={names.map((n) => ({ id: n, label: n }))} /><Segmented label="Speed" value={speed} onChange={setSpeed} options={[{ id: "1", label: "1×" }, { id: "3", label: "3×" }, { id: "8", label: "8×" }]} /></div><span className="muted">{duration(now?.t ?? 0)} of {duration(log.seconds)}, quiet stretches skipped</span></div>
      <div className="w-line" role="progressbar" aria-valuemin={0} aria-valuemax={log.events.length} aria-valuenow={at} aria-label="Position"><i style={{ width: `${(at / log.events.length) * 100}%` }} />{log.events.map((e, i) => e.alarm && <b key={i} style={{ left: `${(i / log.events.length) * 100}%` }} className={i < at ? "on" : ""} />)}</div></section></>;
}

function Attacks() {
  const act = useAct(), can = useCan("lab"), q = useQuery({ queryKey: ["replay"], queryFn: () => api<Replay>("/replay"), refetchInterval: (x) => (x.state.data?.ready ? false : 2500), staleTime: Infinity }), [asked, setAsked] = useState(false);
  return <Load q={q} height={500}>{(r) => (r.ready ? <Recorded r={r} /> : <div className="w-ask"><Empty title="Watch real attacks on a real server"><p style={{ maxWidth: "54ch" }}>Researchers published two logs of sign-in attempts against real Linux servers. AegisAI downloads them, reads them with the same code the sensor uses, and replays what it saw.</p><button className="btn primary" style={{ marginTop: 14 }} disabled={!can || asked || act.isPending} onClick={() => act.mutate(() => post("/evaluations", { kind: "real_logs" }), { onSuccess: () => setAsked(true) })}>{asked ? "Reading the logs…" : "Read the logs"}</button>{!can && <p className="small faint">Needs the responder role.</p>}</Empty></div>)}</Load>;
}

export default function Wall() {
  const [p, setP] = useSearchParams(), view = p.get("view") === "attacks" ? "attacks" : "now", live = useLive(), lab = useLab();
  const q = useQuery({ queryKey: ["wall"], queryFn: () => api<Data>("/wall"), refetchInterval: 5000, enabled: view === "now" });
  const alarm = view === "now" && !!q.data?.incidents.length;
  return <div className={`wallpage ${alarm ? "alarm" : ""}`}><header className="w-head"><img src={asset("emblem.svg")} alt="" width={34} /><h1>{view === "attacks" ? "Recorded attacks" : `${lab ? "Practice lab" : "My systems"}, ${DEMO ? "recorded" : "live"}`}</h1><Segmented label="View" value={view} onChange={(v) => setP(v === "attacks" ? { view: v } : {})} options={[{ id: "now", label: "Now" }, { id: "attacks", label: "Real attacks" }]} />
    <span className="grow" />{live.state !== "live" && <span className="no small" role="status">Not connected</span>}<Clock />
    <button className="btn ghost icon" aria-label="Full screen" title="Full screen" onClick={() => void (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen?.())}><Maximize size={17} /></button><Link className="btn ghost icon" to="/overview" aria-label="Close the live wall" title="Close"><X size={19} /></Link></header>
    {view === "attacks" ? <Attacks /> : q.data ? <Now d={q.data} /> : q.error ? <Notice tone="bad">{q.error.message}</Notice> : <div className="w-ask" role="status">Loading</div>}</div>;
}
