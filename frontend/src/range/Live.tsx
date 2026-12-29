import { useQueries, useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Crosshair, RotateCcw, Volume2, VolumeX, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, finished, post } from "../api/client";
import type { Action, Incident, LabRun, LabRunDetail, LabState, Paged, RunIncident, Scenarios } from "../api/types";
import { DEMO } from "../app/demo";
import { useCan, useMe } from "../app/session";
import { Approve, ExpiredPlan, useAct } from "../components/ActionCard";
import { EventTimeline } from "../components/Evidence";
import { Chip, Empty, Modal, Notice, Status } from "../components/ui";
import { dateTime, MODE, sentence, short, time } from "../utils/format";
import { keep, kept } from "../utils/keep";
import { extraAccess, FILES, hired, NAMES, notApproved, runName, runState } from "./company";
import { Scene, type NodeId } from "./engine";
import { Phases, Reel } from "./Reel";
import { thing } from "./say";
import { Stage, type Inset, type Label } from "./Stage";
import { DOING, labelFor } from "./labels";
import { chain, story } from "./story";
import { useStory } from "./useStory";

const INSET: Inset = { left: 322, right: 392, top: 60, bottom: 176 };

/** The reset runs in the worker, so wait for its real outcome before saying it happened. */
export async function resetLab() {
  await finished((await post<{ job_id: string }>("/lab/reset", { confirm: "RESET" })).job_id, "The reset");
}

function ActionLine({ action, waiting }: { action: Action; waiting: boolean }) {
  const can = useCan("respond"), [open, setOpen] = useState(false), left = action.approvals_needed - action.approved_by.length, mine = action.approved_by.includes(useMe().email);
  return <li className="duty"><div className="row between start" style={{ flexWrap: "nowrap" }}><div><b>{/^[A-Z_]+$/.test(action.title) ? sentence(action.title) : action.title}</b><br /><span className="mono faint break">{action.target}</span></div>{!(waiting && action.status === "PROPOSED") && <Status value={action.status} />}</div>
    {action.status === "DENIED" && action.decision && <p className="small muted">{action.decision.reason}</p>}
    {action.status === "PROPOSED" && waiting && <><button className="btn primary sm" disabled={!can || mine} title={can ? undefined : "Needs the responder role"} onClick={() => setOpen(true)}>Review and approve</button>{action.approvals_needed > 1 && <span className="small muted">{mine ? "You approved. Someone else must too" : left === 1 ? "One more person must approve" : `${left} people must approve`}</span>}</>}
    {open && <Approve action={action} onClose={() => setOpen(false)} />}</li>;
}

function Duties({ items, shown }: { items: RunIncident[]; shown: Map<string, string> }) {
  const full = useQueries({ queries: items.map((i) => ({ queryKey: ["incident", i.id], queryFn: () => api<Incident>(`/incidents/${i.id}`), refetchInterval: 15_000 })) });
  return <div className="duties">{items.map((i, n) => { const d = full[n]?.data, plan = d?.plans[0]; return <section key={i.id} aria-label={i.ref}><div className="row between" style={{ flexWrap: "nowrap" }}><h3><span className="mono faint">{i.ref}</span> {i.title}</h3></div>
    <div className="row between"><Status value={shown.get(i.id) ?? i.status} /><Link className="small row tight" to={`/incidents/${i.id}`}>Open the incident<ArrowUpRight size={14} aria-hidden /></Link></div>
    {plan && <ul>{plan.actions.map((a) => <ActionLine key={a.id} action={a} waiting={plan.status === "open" && !plan.expired && d.status === "AWAITING_APPROVAL"} />)}</ul>}{plan?.expired && d?.status === "AWAITING_APPROVAL" && <ExpiredPlan incident={i.id} />}
    {i.status === "ROLLBACK_PENDING" && <Notice tone="bad">The repair ran, but the checks failed. Open the incident to roll it back.</Notice>}
    {i.status === "INVESTIGATING" && !plan && <p className="small muted">No plan yet. Open the incident to choose one.</p>}</section>; })}</div>;
}

function Inspector({ id, state, effect, extra, onClose }: { id: string; state: LabState | null; effect: string; extra?: ReactNode; onClose: () => void }) {
  const mine = FILES[id], files = mine && state ? Object.values(state.files).filter((f) => mine(f.fixture_id)) : [], open = state ? extraAccess(state) : [], name = (a: string) => state?.accounts.find((x) => x.id === a)?.name ?? a;
  const list = files.length > 0 && <ul className="stack s">{files.map((f) => <li key={f.fixture_id} className="row between"><span>{f.file}<br /><span className="mono faint">{short(f.hash)}{!f.matches_baseline && ` (approved: ${short(f.approved_hash)})`}</span></span><Chip tone={f.matches_baseline ? "good" : "bad"}>{f.matches_baseline ? "Approved" : "Changed"}</Chip></li>)}</ul>;
  const body: Record<string, ReactNode> = {
    "asset-portal": <>{list}<p className="small muted">The fingerprint is read from the file itself, not from the event log.</p></>, "asset-checkout": <>{list}<p className="small muted">The page customers pay on. One extra script here could read every card number.</p></>,
    "asset-documents": <>{list}{open.map(([doc, a]) => <Notice key={doc + a} tone="bad">{name(a)} can open {thing(doc)}. Nobody approved that.</Notice>)}</>,
    "asset-identity": <ul className="stack s">{state?.accounts.map((a) => <li key={a.id} className="row between"><span>{a.name}{!hired(state, a.id) && <><br /><span className="small no">Nobody asked for this account</span></>}</span><Status value={a.status} /></li>)}</ul>,
    "asset-helpdesk": <p className="muted">Anyone can write a ticket, so its text is only ever data. <Link to="/lab?view=hijack">Try to hijack the AI yourself</Link>.</p>,
    core: <ol className="chainlist"><li><b>Detectors</b> read events</li><li><b>AI</b> explains and suggests</li><li><b>Policy gateway</b> refuses what the evidence does not support</li><li><b>You</b> approve one exact action</li><li><b>Executor</b> makes that change and nothing else</li><li><b>Verifier</b> reads the system again on its own</li></ol>,
    intruder: <><p className="muted">{effect}</p><p className="small faint">This is a script inside the lab. It uses the lab's own functions and sends nothing to the internet.</p></>,
    staff: <p className="muted">Ordinary work is mixed in, so detection has to tell it apart from the attack.</p>,
  };
  const title = NAMES[id] ?? { core: "AegisAI", intruder: "Intruder", staff: "Staff" }[id] ?? "";
  return <section className="inspect panel" aria-label={title}><div className="row between"><h2>{title}</h2><button className="btn ghost icon sm" aria-label="Close" onClick={onClose}><X size={16} /></button></div>{!state && NAMES[id] && id !== "asset-helpdesk" ? <p className="muted">The lab's state cannot be read right now.</p> : body[id]}{extra}</section>;
}

function StateTable({ state }: { state: LabState }) {
  const open = extraAccess(state);
  return <div className="stack"><ul className="stack s">{Object.values(state.files).map((f) => <li key={f.fixture_id} className="row between"><span>{f.file}<br /><span className="mono faint">{short(f.hash)}</span></span><Chip tone={f.matches_baseline ? "good" : "bad"}>{f.matches_baseline ? "Approved" : "Changed"}</Chip></li>)}</ul>
    <ul className="stack s">{state.accounts.map((a) => <li key={a.id} className="row between"><span>{a.name}{open.some(([, who]) => who === a.id) && <><br /><span className="small no">Unapproved access to {open.filter(([, who]) => who === a.id).map(([doc]) => thing(doc)).join(", ")}</span></>}{!hired(state, a.id) && <><br /><span className="small no">Nobody asked for this account</span></>}</span><Status value={a.status} /></li>)}</ul></div>;
}

export function ResetDialog({ onClose }: { onClose: () => void }) {
  const act = useAct("The lab is back to its approved state.");
  return <Modal title="Reset the lab" onClose={onClose}>{DEMO ? <p>This takes the demo back to its start. The attacks you have beaten are no longer ticked.</p> : <p>This restores the lab's files, accounts and access lists, and dismisses open lab incidents. Audit history, finished incidents and the attacks you have beaten are kept.</p>}<div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn danger" disabled={act.isPending} onClick={() => act.mutate(resetLab, { onSettled: onClose })}>{act.isPending ? "Resetting…" : "Reset lab"}</button></div></Modal>;
}

/** One lab run as a picture that plays: the scene, the log, the decisions a person must make, and the recording.
 *  `left` is the panel that chooses what happens next, so the attack library and the attack builder share everything else. */
export function Live({ d, tabs, id, fresh, onRun, aims, effect, left, empty, extra, onReset, pick, onSuspense }: { d: Scenarios; tabs: ReactNode; id: string; fresh: boolean; onRun: (id: string) => void; aims: NodeId[]; effect: string; left: ReactNode; empty: string; extra?: (node: string) => ReactNode; onReset: () => void; pick?: (run: LabRun) => boolean; onSuspense?: (yes: boolean) => void }) {
  const can = useCan("lab"), [picked, setPicked] = useState(""), [sound, setSound] = useState(() => kept("aegis-sound") === "1"), [scene] = useState(() => new Scene()), log = useRef<HTMLOListElement>(null);
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Paged<LabRun>>("/lab/runs?size=12") });
  const run = useQuery({ queryKey: ["run", id], queryFn: () => api<LabRunDetail>(`/lab/runs/${id}`), enabled: !!id, refetchInterval: (x) => (["queued", "running"].includes(x.state.data?.status ?? "") ? 700 : false) });
  const r = run.data, state = d.state, beats = useMemo(() => (r && r.status !== "solving" ? story(r, state) : []), [r, state]);
  const starting = !!id && fresh && !beats.length && r?.status !== "failed", p = useStory(scene, id, beats, fresh && !!id, starting), { now } = p;
  const suspense = starting || (p.at < beats.length && (now.phase ?? "attack") === "attack");
  useEffect(() => { onSuspense?.(suspense); }, [onSuspense, suspense]);
  useEffect(() => { scene.clear(); }, [scene, id]);
  useEffect(() => { scene.aim(p.playing || starting ? [] : aims); }, [scene, aims, p.playing, starting]);
  useEffect(() => { log.current?.scrollTo({ top: log.current.scrollHeight }); }, [p.at]);
  const odd = notApproved(state), waiting = now.phase === "decide" && [...now.status.values()].includes("AWAITING_APPROVAL"), over = !!r?.incidents.length && [...now.status.values()].every((s) => s === "RESOLVED") && p.at >= beats.length;
  const labels: Label[] = [...scene.sites.map((s) => labelFor(s.id, NAMES[s.id]!, now, p.ended && odd.has(s.id))),
    { id: "core", name: "AegisAI", note: starting || p.playing ? DOING[now.phase ?? "attack"] : waiting ? "Waiting for you" : "Watching", tone: "brass" }, { id: "intruder", name: "Intruder", note: p.attacking ? "Attacking" : "Outside", tone: p.attacking ? "bad" : "" }, { id: "staff", name: "Staff", note: "Normal work", tone: "" }];
  const list = (runs.data?.items ?? []).filter(pick ?? (() => true)).slice(0, 8), title = r ? runName(r, d.items) : "";
  return <>
    <section className="range" aria-label="Attack range"><Stage scene={scene} labels={labels} picked={picked} onPick={setPicked} inset={INSET} />
      <header className="r-head"><h1>Attack range</h1>{tabs}<span className="grow" /><button className="btn ghost sm" onClick={() => { scene.recentre(); }}><Crosshair size={15} aria-hidden />Reset view</button>
        <button className="btn ghost icon sm" aria-pressed={sound} aria-label="Sound" title={sound ? "Sound is on" : "Sound is off"} onClick={() => { keep("aegis-sound", sound ? "0" : "1"); setSound(!sound); }}>{sound ? <Volume2 size={16} /> : <VolumeX size={16} />}</button>
        <button className="btn sm" disabled={!can} title={can ? undefined : "Needs the responder role"} onClick={onReset}><RotateCcw size={14} aria-hidden />Reset lab</button></header>
      {left}
      <aside className="r-console panel" aria-label="Live log"><div className="row between bar"><h2>{r ? `${title}, ${r.mode === "ai_assisted" ? "AI-assisted" : MODE[r.mode]?.toLowerCase()}` : "Log"}</h2>{r && <span className="mono faint">{p.at}/{beats.length}</span>}</div>
        {!id ? <Empty title="No runs yet">{empty}</Empty> : r?.error ? <Notice tone="bad">{r.error}</Notice> : r?.status === "solving" ? <Empty title="This one is still a mystery"><Link to="/lab?view=mystery">Read the log and solve it</Link></Empty> : <ol className="log" ref={log} tabIndex={0} aria-label="What happened">{starting && <li className="brass"><b>LAUNCH</b><span>Waiting for the lab to finish the attack</span></li>}{beats.slice(0, p.at).map((b) => <li key={b.key} className={b.tone}><time>{time(b.at)}</time><b>{b.tag}</b><span>{b.text}{b.techniques?.map((t) => <i key={t.id} className="tech">{t.id}</i>)}</span></li>)}</ol>}
        {r && r.incidents.length > 0 && now.status.size > 0 && (now.phase === "decide" || now.phase === "repair" || now.phase === "prove" || p.at >= beats.length) && <Duties items={r.incidents.filter((i) => now.status.has(i.id))} shown={p.at >= beats.length ? new Map() : now.status} />}</aside>
      <div className="r-dock panel"><Phases beats={beats} p={p} over={over} /><Reel beats={beats} p={p} scene={scene} />
        <ul className="path" aria-label="Techniques detected">{now.techniques.length ? chain(now.techniques).map(([tactic, all]) => <li key={tactic}><small>{tactic === "ai" ? "Attack on the AI" : sentence(tactic.replaceAll("-", " "))}</small><span className="row tight">{all.map((t) => <a key={t.id} className="tech" href={t.url} target="_blank" rel="noreferrer" title={t.name} aria-label={`${t.id} ${t.name}`}>{t.id}</a>)}</span></li>) : <li className="none">Techniques appear here once a detector sees them.</li>}</ul></div>
      {picked && <Inspector id={picked} state={state} effect={effect} extra={extra?.(picked)} onClose={() => setPicked("")} />}
    </section>
    <p className="small faint" style={{ margin: "14px 0 24px" }}>Everything in this picture is replayed from what the isolated lab really recorded. The people, accounts and files are fictional.</p>
    <div className="grid"><section className="card c8 stack"><div className="row between"><h2>{r ? `${title}: events the lab recorded` : "Recorded events"}</h2>{r && <span className="row tight"><Chip tone={r.status === "completed" ? "good" : r.status === "failed" ? "bad" : "info"}>{runState(r.status)}</Chip><span className="mono faint">state {short(r.before_hash)} → {short(r.after_hash)}</span></span>}</div>{r?.events.length ? <div className="scrollbox"><EventTimeline events={r.events} freshId={p.playing ? p.current?.key : undefined} /></div> : <p className="muted">Launch an attack to fill this list.</p>}</section>
      <div className="stack c4 even"><section className="card stack"><div className="row between"><h2>Lab right now</h2>{state && <span className="mono faint">{short(state.state_hash)}</span>}</div>{state ? <StateTable state={state} /> : <p className="muted">{d.mystery ? "Hidden while a mystery is open, because it would give the answer away." : "Not reachable."}</p>}</section>
        <section className="card stack"><h2>Recent runs</h2>{list.length ? <ul className="stack s">{list.map((x) => <li key={x.id}><button className="evrow" aria-current={x.id === id} onClick={() => { onRun(x.id); scrollTo({ top: 0, behavior: "smooth" }); }}><span><span className="title">{runName(x, d.items)}</span> <span className="muted">{MODE[x.mode]}{x.scenario !== "MYSTERY" && `, seed ${x.seed}`}{x.inject_failure && ", failure drill"}</span><br /><span className="small faint">{dateTime(x.created_at)}</span></span>{x.id === id && <Chip tone="info">Shown</Chip>}</button></li>)}</ul> : <p className="muted">None yet.</p>}</section></div></div></>;
}
