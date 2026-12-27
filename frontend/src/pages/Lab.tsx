import { useQueries, useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Crosshair, Pause, Play, RotateCcw, Volume2, VolumeX, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { Action, Incident, LabRun, LabRunDetail, LabState, Mode, Paged, RunIncident, Scenario, Scenarios } from "../api/types";
import { useCan, useLab, useMe } from "../app/session";
import { Approve, useAct } from "../components/ActionCard";
import { EventTimeline } from "../components/Evidence";
import { SwitchSpace } from "../components/Spaces";
import { Chip, Empty, Load, Modal, Notice, PageHead, Segmented, Status, Tabs } from "../components/ui";
import { Scene, type NodeId } from "../range/engine";
import { HoldButton } from "../range/HoldButton";
import { Hijack } from "../range/Hijack";
import { play } from "../range/sound";
import { Stage, type Label } from "../range/Stage";
import { chain, PHASES, scene as sceneAt, story, TARGETS, type Beat } from "../range/story";
import { dateTime, MODE, sentence, short, time } from "../utils/format";

const INSET = { left: 316, right: 392, top: 60, bottom: 176 };
const WRONG: Record<NodeId, string> = { identity: "Account taken over", portal: "Settings weakened", documents: "File altered", helpdesk: "Hostile ticket" };
const NAMES: Record<NodeId, string> = { identity: "Identity service", portal: "Sample portal", documents: "Document store", helpdesk: "Help-desk inbox" };
const payroll = "doc-payroll";

/** The reset runs in the worker, so wait for its real outcome before saying it happened. */
async function resetLab() {
  const { job_id } = await post<{ job_id: string }>("/lab/reset", { confirm: "RESET" });
  for (let i = 0; i < 60; i++) {
    const job = await api<{ status: string; error: string }>(`/jobs/${job_id}`);
    if (job.status === "done") return;
    if (job.status === "failed") throw new Error(job.error || "The reset failed.");
    await new Promise((done) => setTimeout(done, 250));
  }
  throw new Error("The reset is still waiting. Check that the worker is running.");
}

/** Where we are in the story of a run. A run launched here plays from the start; an older one opens at its end. */
function usePlayback(id: string, beats: Beat[], fresh: boolean, onBeat: (b: Beat) => void) {
  const [s, set] = useState({ id: "", at: 0, playing: true }), [speed, setSpeed] = useState("1"), fire = useRef(onBeat);
  useEffect(() => { fire.current = onBeat; });
  if (s.id !== id && (fresh || beats.length)) set({ id, at: fresh ? 0 : beats.length, playing: true });
  const at = Math.min(s.at, beats.length);
  useEffect(() => {
    if (!s.playing || at >= beats.length) return;
    const timer = setTimeout(() => { fire.current(beats[at]!); set((x) => ({ ...x, at: at + 1 })); }, (at ? beats[at - 1]!.ms : 500) / Number(speed));
    return () => clearTimeout(timer);
  }, [at, beats, speed, s.playing]);
  return { at, playing: s.playing && at < beats.length, speed, setSpeed, seek: (n: number) => set((x) => ({ ...x, at: n, playing: false })), toggle: () => set((x) => ({ ...x, at: at >= beats.length ? 0 : at, playing: at >= beats.length || !x.playing })) };
}

function ActionLine({ action, waiting }: { action: Action; waiting: boolean }) {
  const can = useCan("respond"), [open, setOpen] = useState(false), left = action.approvals_needed - action.approved_by.length, mine = action.approved_by.includes(useMe().email);
  return <li className="duty"><div className="row between start" style={{ flexWrap: "nowrap" }}><div><b>{/^[A-Z_]+$/.test(action.title) ? sentence(action.title) : action.title}</b><br /><span className="mono faint break">{action.target}</span></div>{!(waiting && action.status === "PROPOSED") && <Status value={action.status} />}</div>
    {action.status === "DENIED" && action.decision && <p className="small muted">{action.decision.reason}</p>}
    {action.status === "PROPOSED" && waiting && <><button className="btn primary sm" disabled={!can || mine} title={can ? undefined : "Needs the responder role"} onClick={() => setOpen(true)}>Review and approve</button>{action.approvals_needed > 1 && <span className="small muted">{mine ? "You approved. Someone else must too" : left === 1 ? "One more person must approve" : `${left} people must approve`}</span>}</>}
    {open && <Approve action={action} onClose={() => setOpen(false)} />}</li>;
}

function Duties({ items, shown }: { items: RunIncident[]; shown: Map<string, string> }) {
  const full = useQueries({ queries: items.map((i) => ({ queryKey: ["incident", i.id], queryFn: () => api<Incident>(`/incidents/${i.id}`) })) });
  return <div className="duties">{items.map((i, n) => { const d = full[n]?.data, plan = d?.plans[0]; return <section key={i.id} aria-label={i.ref}><div className="row between" style={{ flexWrap: "nowrap" }}><h3><span className="mono faint">{i.ref}</span> {i.title}</h3></div>
    <div className="row between"><Status value={shown.get(i.id) ?? i.status} /><Link className="small row tight" to={`/incidents/${i.id}`}>Open the incident<ArrowUpRight size={14} aria-hidden /></Link></div>
    {plan && <ul>{plan.actions.map((a) => <ActionLine key={a.id} action={a} waiting={plan.status === "open" && d.status === "AWAITING_APPROVAL"} />)}</ul>}
    {i.status === "ROLLBACK_PENDING" && <Notice tone="bad">The repair ran, but the checks failed. Open the incident to roll it back.</Notice>}
    {i.status === "INVESTIGATING" && !plan && <p className="small muted">No plan yet. Open the incident to choose one.</p>}</section>; })}</div>;
}

function Inspector({ id, state, scenario, onClose }: { id: string; state: LabState | null; scenario: Scenario; onClose: () => void }) {
  const file = (f: string) => { const x = state?.files[f]; return x && <div key={f} className="stack s"><div className="row between"><b>{x.file}</b><Chip tone={x.matches_baseline ? "good" : "bad"}>{x.matches_baseline ? "Approved" : "Changed"}</Chip></div><dl className="meta"><dt>Live</dt><dd className="mono">{short(x.hash)}</dd><dt>Approved</dt><dd className="mono">{short(x.approved_hash)}</dd></dl></div>; };
  const body: Record<string, [string, ReactNode]> = {
    portal: [NAMES.portal, <>{file("cfg-portal")}<p className="small muted">A settings file. The fingerprint above is read from the file itself, not from the event log.</p></>],
    documents: [NAMES.documents, <>{file(payroll)}<ul className="stack s">{(state?.acl[payroll] ?? []).map((a) => <li key={a} className="row between"><span>{state!.accounts.find((x) => x.id === a)?.name ?? a}</span>{state!.approved_acl[payroll]?.includes(a) ? <Chip tone="good">May read payroll</Chip> : <Chip tone="bad">Never approved</Chip>}</li>)}</ul></>],
    identity: [NAMES.identity, <ul className="stack s">{state?.accounts.map((a) => <li key={a.id} className="row between"><span>{a.name}</span><Status value={a.status} /></li>)}</ul>],
    helpdesk: [NAMES.helpdesk, <p className="muted">Anyone can write a ticket, so its text is only ever data. <Link to="/lab?view=hijack">Try to hijack the AI yourself</Link>.</p>],
    core: ["AegisAI", <ol className="chainlist"><li><b>Detectors</b> read events</li><li><b>AI</b> explains and suggests</li><li><b>Policy gateway</b> refuses what the evidence does not support</li><li><b>You</b> approve one exact action</li><li><b>Executor</b> makes that change and nothing else</li><li><b>Verifier</b> reads the system again on its own</li></ol>],
    intruder: ["Intruder", <><p className="muted">{scenario.effect}</p><p className="small faint">This is a script inside the lab. It uses the lab's own functions and sends nothing to the internet.</p></>],
    staff: ["Staff", <p className="muted">Ordinary work by Mara and the report service is mixed in, so detection has to tell it apart from the attack.</p>],
  };
  const [title, content] = body[id] ?? ["", null];
  return <section className="inspect panel" aria-label={title}><div className="row between"><h2>{title}</h2><button className="btn ghost icon sm" aria-label="Close" onClick={onClose}><X size={16} /></button></div>{content}</section>;
}

function StateTable({ state }: { state: LabState }) {
  return <div className="stack"><ul className="stack s">{Object.values(state.files).map((f) => <li key={f.fixture_id} className="row between"><span>{f.file}<br /><span className="mono faint">{short(f.hash)}</span></span><Chip tone={f.matches_baseline ? "good" : "bad"}>{f.matches_baseline ? "Approved" : "Changed"}</Chip></li>)}</ul>
    <ul className="stack s">{state.accounts.map((a) => <li key={a.id} className="row between"><span>{a.name}{!state.approved_acl[payroll]?.includes(a.id) && state.acl[payroll]?.includes(a.id) && <><br /><span className="small no">Unapproved payroll access</span></>}</span><Status value={a.status} /></li>)}</ul></div>;
}

export function Lab() {
  const [p, setP] = useSearchParams(), view = p.get("view") === "hijack" ? "hijack" : "range";
  if (!useLab()) return <><PageHead title="Attack range" /><div className="card"><SwitchSpace to="lab">Staged attacks only ever run against the pretend company.</SwitchSpace></div></>;
  const tabs = <Tabs tabs={[{ id: "range", label: "Attack the company" }, { id: "hijack", label: "Hijack the AI" }]} value={view} onChange={(v) => setP(v === "hijack" ? { view: v } : {})} />;
  return view === "hijack" ? <><PageHead title="Attack range">Write the message that makes the AI misbehave, and watch three separate layers read it.</PageHead>{tabs}<Hijack /></> : <Range tabs={tabs} />;
}

function Range({ tabs }: { tabs: ReactNode }) {
  const [p, setP] = useSearchParams(), can = useCan("lab"), act = useAct();
  const [scenario, setScenario] = useState("LAB-05"), [mode, setMode] = useState<Mode>("ai_assisted"), [seed, setSeed] = useState("1"), [fail, setFail] = useState(false), [resetting, setResetting] = useState(false);
  const [launched, setLaunched] = useState(""), [picked, setPicked] = useState(""), [sound, setSound] = useState(() => localStorage.getItem("aegis-sound") === "1");
  const [scene] = useState(() => new Scene()), log = useRef<HTMLOListElement>(null);
  const q = useQuery({ queryKey: ["lab"], queryFn: () => api<Scenarios>("/lab/scenarios"), refetchInterval: 10_000 });
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Paged<LabRun>>("/lab/runs?size=8") });
  const id = p.get("run") ?? runs.data?.items[0]?.id ?? "";
  const run = useQuery({ queryKey: ["run", id], queryFn: () => api<LabRunDetail>(`/lab/runs/${id}`), enabled: !!id, refetchInterval: (x) => (["queued", "running"].includes(x.state.data?.status ?? "") ? 700 : false) });
  const beats = useMemo(() => (run.data ? story(run.data, q.data?.state) : []), [run.data, q.data?.state]);
  const pb = usePlayback(id, beats, launched === id && !!id, (b) => {
    if (b.node && b.act === "event") { scene.event(b.node, !!b.hostile, !!b.refused); play(b.hostile ? "hostile" : "event"); }
    if (b.act === "change" && b.node) { scene.event(b.node, true, false); play("hostile"); }
    if (b.act === "scan") { scene.scan(); play("detect"); }
    if (b.act === "refuse") { scene.refuse("identity"); play("refuse"); }
    if (b.act === "repair" && b.node) { scene.repair(b.node); play("repair"); }
    if (b.act === "prove" && b.node) { scene.prove(b.node); if (b.status === "RESOLVED") play("proven"); }
  });
  const now = useMemo(() => sceneAt(beats, pb.at), [beats, pb.at]), current = beats[pb.at - 1], starting = !!id && launched === id && !beats.length && run.data?.status !== "failed";
  const attacking = starting || (pb.playing && now.phase === "attack");
  useEffect(() => { for (const n of Object.keys(NAMES) as NodeId[]) scene.look(n, now.looks[n] ?? "calm"); }, [scene, now]);
  useEffect(() => { scene.attack(attacking); scene.focus(starting ? "intruder" : attacking ? current?.node ?? "intruder" : null); }, [scene, attacking, starting, current?.node]);
  useEffect(() => { scene.aim(pb.playing || starting ? [] : TARGETS[scenario] ?? []); }, [scene, scenario, pb.playing, starting]);
  useEffect(() => { log.current?.scrollTo({ top: log.current.scrollHeight }); }, [pb.at]);

  return <Load q={q} height={700}>{(d) => {
    const chosen = d.items.find((s) => s.id === scenario) ?? d.items[0]!, m = d.modes.find((x) => x.id === mode)!, r = run.data, state = d.state;
    const ended = pb.at >= beats.length && !starting, odd: Record<NodeId, boolean> = { identity: !!state?.accounts.some((a) => a.status !== "active"), portal: state?.files["cfg-portal"]?.matches_baseline === false, documents: state?.files[payroll]?.matches_baseline === false || !!state?.acl[payroll]?.some((a) => !state.approved_acl[payroll]?.includes(a)), helpdesk: false };
    const labels: Label[] = [...(Object.keys(NAMES) as NodeId[]).map((n): Label => { const l = now.looks[n]; return { id: n, name: NAMES[n], note: l === "hit" ? (n === "documents" && !now.altered.has(n) ? "Intruder reading" : WRONG[n]) : l === "busy" ? "Repairing" : l === "safe" ? (n === "helpdesk" ? "Attack refused" : "Repair proven") : ended && odd[n] ? "Not as approved" : "As approved", tone: l === "hit" ? "bad" : l === "busy" ? "brass" : l === "safe" ? "good" : ended && odd[n] ? "warn" : "" }; }),
      { id: "core", name: "AegisAI", note: starting || pb.playing ? { attack: "Collecting events", detect: "Detecting", explain: "Explaining", decide: "Deciding", repair: "Repairing", prove: "Checking" }[now.phase ?? "attack"] : now.phase === "decide" && [...now.status.values()].includes("AWAITING_APPROVAL") ? "Waiting for you" : "Watching", tone: "brass" }, { id: "intruder", name: "Intruder", note: attacking ? "Attacking" : "Outside", tone: attacking ? "bad" : "" }, { id: "staff", name: "Staff", note: "Normal work", tone: "" }];
    const at = PHASES.findIndex((x) => x.id === now.phase), over = r?.incidents.length && [...now.status.values()].every((s) => s === "RESOLVED") && pb.at >= beats.length;
    const launch = () => act.mutate(async () => { scene.clear(); setPicked(""); const made = await post<LabRun>("/lab/runs", { scenario: chosen.id, mode, seed: Math.min(9999, Math.max(1, Number(seed) || 1)), inject_failure: fail }); setLaunched(made.id); setP({ run: made.id }); });
    return <>
      <section className="range" aria-label="Attack range"><Stage scene={scene} labels={labels} picked={picked} onPick={setPicked} inset={INSET} />
        <header className="r-head"><h1>Attack range</h1>{tabs}<span className="grow" /><button className="btn ghost sm" onClick={() => { scene.recentre(); }}><Crosshair size={15} aria-hidden />Reset view</button>
          <button className="btn ghost icon sm" aria-pressed={sound} aria-label="Sound" title={sound ? "Sound is on" : "Sound is off"} onClick={() => { localStorage.setItem("aegis-sound", sound ? "0" : "1"); setSound(!sound); }}>{sound ? <Volume2 size={16} /> : <VolumeX size={16} />}</button>
          <button className="btn sm" disabled={!can} title={can ? undefined : "Needs the responder role"} onClick={() => setResetting(true)}><RotateCcw size={14} aria-hidden />Reset lab</button></header>

        <aside className="r-ops panel" aria-label="Choose an attack"><ul>{d.items.map((s) => <li key={s.id}><button className="scen" aria-pressed={s.id === chosen.id} onClick={() => { setScenario(s.id); if (!s.can_fail) setFail(false); }}><span className="mono">{s.id}</span><b>{s.title}</b>{s.busy && <span className="inuse">In use</span>}</button></li>)}</ul>
          <div className="brief"><p>{chosen.effect}</p><ul className="row tight" aria-label="Techniques">{chosen.techniques.map((t) => <li key={t.id}><a className="tech" href={t.url} target="_blank" rel="noreferrer" title={t.name}>{t.id}</a></li>)}</ul></div>
          <div className="arm"><Segmented label="Protection mode" value={mode} onChange={setMode} options={d.modes.map((x) => ({ id: x.id, label: x.label }))} /><p className="small muted">{m.detail}</p>
            <div className="row between"><label className="row tight"><span className="small muted">Seed</span><input className="input" style={{ width: 74, minHeight: 30, padding: "3px 8px" }} type="number" min={1} max={9999} value={seed} onChange={(e) => setSeed(e.target.value)} /></label>{chosen.can_fail && <label className="check small"><input type="checkbox" checked={fail} onChange={(e) => setFail(e.target.checked)} /><span>Break the first repair</span></label>}</div>
            {d.error ? <Notice tone="bad"><b>The lab is offline.</b> {d.error}</Notice> : chosen.busy ? <Notice tone="warn">{chosen.busy}</Notice> : null}
            <HoldButton disabled={!can || !!chosen.busy || act.isPending || !!d.error || starting} title={can ? undefined : "Needs the responder role"} onFire={launch}>Launch {chosen.id}</HoldButton>{!can && <span className="small faint">Your role can watch the lab but not run it.</span>}</div></aside>

        <aside className="r-console panel" aria-label="Live log"><div className="row between bar"><h2>{r ? `${r.scenario}, ${r.mode === "ai_assisted" ? "AI-assisted" : MODE[r.mode]?.toLowerCase()}` : "Log"}</h2>{r && <span className="mono faint">{pb.at}/{beats.length}</span>}</div>
          {!id ? <Empty title="No runs yet">Choose an attack, then hold the launch button.</Empty> : r?.error ? <Notice tone="bad">{r.error}</Notice> : <ol className="log" ref={log} tabIndex={0} aria-label="What happened">{starting && <li className="brass"><b>LAUNCH</b><span>Waiting for the lab to finish the attack</span></li>}{beats.slice(0, pb.at).map((b) => <li key={b.key} className={b.tone}><time>{time(b.at)}</time><b>{b.tag}</b><span>{b.text}{b.techniques?.map((t) => <i key={t.id} className="tech">{t.id}</i>)}</span></li>)}</ol>}
          {r && r.incidents.length > 0 && now.status.size > 0 && (now.phase === "decide" || now.phase === "repair" || now.phase === "prove" || pb.at >= beats.length) && <Duties items={r.incidents.filter((i) => now.status.has(i.id))} shown={pb.at >= beats.length ? new Map() : now.status} />}</aside>

        <div className="r-dock panel"><ol className="phases" aria-label="Stages">{PHASES.map((x, i) => <li key={x.id} className={i === at && !over ? "now" : (over || i < at) && beats.some((b) => b.phase === x.id) ? "done" : ""} aria-current={i === at ? "step" : undefined}>{x.label}</li>)}</ol>
          <div className="row reel"><button className="btn icon sm" aria-label={pb.playing ? "Pause" : pb.at >= beats.length ? "Replay the attack" : "Continue"} disabled={!beats.length} onClick={() => { if (pb.at >= beats.length) scene.clear(); pb.toggle(); }}>{pb.playing ? <Pause size={15} /> : <Play size={15} />}</button>
            <div className="scrub"><div aria-hidden>{beats.map((b, i) => <i key={b.key} className={`${b.tone} ${i < pb.at ? "on" : ""}`} />)}</div><input type="range" min={0} max={beats.length} value={pb.at} disabled={!beats.length} aria-label="Position in the recording" aria-valuetext={current ? `${current.tag.toLowerCase()}: ${current.text}` : "Start"} onChange={(e) => pb.seek(Number(e.target.value))} /></div>
            <Segmented label="Speed" value={pb.speed} onChange={pb.setSpeed} options={[{ id: "1", label: "1×" }, { id: "2", label: "2×" }, { id: "4", label: "4×" }]} /></div>
          <ul className="path" aria-label="Techniques detected">{now.techniques.length ? chain(now.techniques).map(([tactic, list]) => <li key={tactic}><small>{tactic === "ai" ? "Attack on the AI" : sentence(tactic.replaceAll("-", " "))}</small><span className="row tight">{list.map((t) => <a key={t.id} className="tech" href={t.url} target="_blank" rel="noreferrer" title={t.name} aria-label={`${t.id} ${t.name}`}>{t.id}</a>)}</span></li>) : <li className="none">Techniques appear here once a detector sees them.</li>}</ul></div>
        {picked && <Inspector id={picked} state={state} scenario={chosen} onClose={() => setPicked("")} />}
      </section>
      <p className="small faint" style={{ margin: "14px 0 24px" }}>Everything in this picture is replayed from what the isolated lab really recorded. The people, accounts and files are fictional.</p>
      <div className="grid"><section className="card c8 stack"><div className="row between"><h2>{r ? `${r.scenario}: events the lab recorded` : "Recorded events"}</h2>{r && <span className="row tight"><Chip tone={r.status === "completed" ? "good" : r.status === "failed" ? "bad" : "info"}>{r.status === "completed" ? "Staged" : sentence(r.status)}</Chip><span className="mono faint">state {short(r.before_hash)} → {short(r.after_hash)}</span></span>}</div>{r?.events.length ? <div className="scrollbox"><EventTimeline events={r.events} freshId={pb.playing ? current?.key : undefined} /></div> : <p className="muted">Launch an attack to fill this list.</p>}</section>
        <div className="stack c4 even"><section className="card stack"><div className="row between"><h2>Lab right now</h2>{state && <span className="mono faint">{short(state.state_hash)}</span>}</div>{state ? <StateTable state={state} /> : <p className="muted">Not reachable.</p>}</section>
          <section className="card stack"><h2>Recent runs</h2>{runs.data?.items.length ? <ul className="stack s">{runs.data.items.map((x) => <li key={x.id}><button className="evrow" aria-current={x.id === id} onClick={() => { setLaunched(""); setP({ run: x.id }); scrollTo({ top: 0, behavior: "smooth" }); }}><span><span className="title">{x.scenario}</span> <span className="muted">{MODE[x.mode]}, seed {x.seed}{x.inject_failure && ", failure drill"}</span><br /><span className="small faint">{dateTime(x.created_at)}</span></span>{x.id === id && <Chip tone="info">Shown</Chip>}</button></li>)}</ul> : <p className="muted">None yet.</p>}</section></div></div>
      {resetting && <Modal title="Reset the lab" onClose={() => setResetting(false)}><p>This restores the lab's files, accounts and access lists, and dismisses open lab incidents. Audit history and finished incidents are kept.</p><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={() => setResetting(false)}>Cancel</button><button className="btn danger" disabled={act.isPending} onClick={() => act.mutate(resetLab, { onSettled: () => setResetting(false) })}>{act.isPending ? "Resetting…" : "Reset lab"}</button></div></Modal>}</>;
  }}</Load>;
}
