import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronUp, CircleCheck, CircleX, Flag, Lightbulb } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { Drills, Graded, LabRun, Mystery as Case } from "../api/types";
import { DEMO } from "../app/demo";
import { useCan, useMe } from "../app/session";
import { useAct } from "../components/ActionCard";
import { Count } from "../components/motion";
import { Chip, Load, Notice } from "../components/ui";
import { dateTime, duration, plural, sentence, time, words } from "../utils/format";
import { NAMES } from "./company";
import { Scene } from "./engine";
import { HoldButton } from "./HoldButton";
import { ResetDialog } from "./Live";
import { Reel } from "./Reel";
import { failed, say, strange } from "./say";
import { Stage, type Label } from "./Stage";
import type { Beat } from "./story";
import { useStory } from "./useStory";

const ROOM = { left: 0, right: 0, top: 46, bottom: 12 };

function Board({ k, onStart, busy, error, onReset }: { k: Drills; onStart: () => void; busy: boolean; error: string; onReset: () => void }) {
  const can = useCan("lab"), b = k.board, low = [...k.ranks].reverse().find((r) => r.at <= b.points)?.at ?? 0;
  return <div className="grid"><section className="card c7 stack l"><div className="stack"><h2>Can you catch the intruder without help?</h2><p className="muted">The lab stages one of {k.choices.length} attacks and tells nobody which. The detectors stay quiet. You get the raw log, with ordinary work mixed in, and three questions.</p>{DEMO && <p className="small faint">One mystery was recorded for this demo, so it is always the same. Run AegisAI yourself to meet the others.</p>}</div>
    <ol className="scoring"><li><b>50</b><span>What happened?</span></li><li><b>25</b><span>Which line was the first hostile one?</span></li><li><b>25</b><span>What would you do first?</span></li><li><b>−{k.hint_cost}</b><span>For each of three hints</span></li></ol>
    {error && <Notice tone="warn">{error} {can && <button className="linkish" onClick={onReset}>Reset lab</button>}</Notice>}
    <div className="fire"><HoldButton disabled={!can || busy} title={can ? undefined : "Needs the responder role"} onFire={onStart}>Stage a mystery</HoldButton>{!can && <span className="small faint">Your role can read mysteries but not start one.</span>}</div></section>
    <section className="card c5 stack"><div className="row between"><h2>{b.rank}</h2><span className="big mono"><Count value={b.points} /></span></div>
      {b.next ? <><div className="meter rank" role="img" aria-label={`${b.points} of ${b.next.at} points to ${b.next.name}`}><i style={{ width: `${Math.max(2, ((b.points - low) / (b.next.at - low)) * 100)}%` }} /></div><p className="small muted">{b.next.at - b.points} points to {b.next.name.toLowerCase()}</p></> : <p className="small muted">The highest rank there is.</p>}
      <div className="stack s"><h3>Attacks you have named: {b.solved.length} of {b.of}</h3><ul className="tiles">{k.choices.map((c) => { const on = b.solved.includes(c.id); return <li key={c.id} className={on ? "on" : ""}>{on ? c.title : <><span aria-hidden>?</span><span className="sr">Not named yet</span></>}</li>; })}</ul></div>
      {b.recent.length > 0 && <div className="stack s"><h3>Your last cases</h3><ul className="stack s">{b.recent.slice(0, 5).map((r) => <li key={r.id} className="row between"><Link to={`/lab?view=mystery&case=${r.id}`}>{r.title}</Link><span className="small muted">{dateTime(r.at)} <b className="mono">{r.score}</b></span></li>)}</ul></div>}</section></div>;
}

type Filter = { node: string; who: string; kind: string };
const NONE: Filter = { node: "", who: "", kind: "" };
/** The log a person has to read. Before the answer it marks nothing as hostile, because nobody has said so yet. */
function Log({ c, now, following, start, setStart, filter, setFilter, open }: { c: Case; now: string; following: boolean; start: string; setStart: (id: string) => void; filter: Filter; setFilter: (f: Filter) => void; open: boolean }) {
  const [shown, setShown] = useState<Set<string>>(new Set()), box = useRef<HTMLOListElement>(null), name = (id: string | null) => (id ? c.names[id] ?? id : "Someone");
  const people = [...new Set(c.events.map((e) => e.identity_id).filter((x) => x !== null))], kinds = [...new Set(c.events.map((e) => e.event_type))], nodes = [...new Set(c.events.map((e) => e.asset_id))];
  const list = c.events.filter((e) => (!filter.node || e.asset_id === filter.node) && (!filter.who || e.identity_id === filter.who) && (!filter.kind || (filter.kind === "refused" ? failed(e) : filter.kind === "strange" ? strange(e) : e.event_type === filter.kind)));
  const first = c.events.find((e) => e.hostile)?.id;
  useEffect(() => { const row = following ? box.current?.querySelector<HTMLElement>(`[data-id="${now}"]`) : null; if (row && box.current) box.current.scrollTop = row.offsetTop - box.current.clientHeight / 2; }, [now, following]);
  const pick = (key: keyof Filter, label: string, all: string, options: [string, string][]) => <select className="input" aria-label={label} value={filter[key]} onChange={(e) => setFilter({ ...filter, [key]: e.target.value })}><option value="">{all}</option>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>;
  return <section className="card flush casefile"><div className="cardhead"><h2>The log</h2><span className="small faint">{list.length === c.events.length ? plural(list.length, "line") : `${list.length} of ${c.events.length} lines`}</span></div>
    <div className="filters pad">{pick("node", "System", "Every system", nodes.map((n) => [n, NAMES[n] ?? n]))}{pick("who", "Person", "Everybody", people.map((x) => [x, name(x)]))}{pick("kind", "Kind", "Every kind", [["refused", "Only refused"], ["strange", "Only unrecognized devices"], ...kinds.map((x): [string, string] => [x, sentence(x)])])}{Object.values(filter).some(Boolean) && <button className="btn ghost sm" onClick={() => setFilter(NONE)}>Show everything</button>}</div>
    <ol className="caselog" ref={box} tabIndex={0} aria-label="Raw log">{list.map((e, i) => { const said = say(e, name), before = list[i - 1], gap = before ? (Date.parse(e.timestamp) - Date.parse(before.timestamp)) / 1000 : 0, wide = shown.has(e.id); return <li key={e.id} data-id={e.id} className={`${e.id === now && following ? "now" : ""} ${e.id === start ? "start" : ""} ${e.hostile ? "hostile" : ""}`}>
      {gap >= 600 && <p className="gap">{duration(gap)} later</p>}
      <div><time dateTime={e.timestamp}>{time(e.timestamp)}</time><button className="line" aria-expanded={wide} onClick={() => setShown((s) => { const n = new Set(s); if (!n.delete(e.id)) n.add(e.id); return n; })}><b>{said.tag}</b> <span>{said.text}</span>{wide ? <ChevronUp size={14} aria-hidden /> : <ChevronDown size={14} aria-hidden />}</button>
        {open && <button className="btn ghost icon sm" aria-pressed={e.id === start} aria-label={`The attack began here: ${said.tag.toLowerCase()}, ${time(e.timestamp)}`} title="The attack began here" onClick={() => setStart(e.id === start ? "" : e.id)}><Flag size={14} /></button>}{e.id === first && <Chip tone="bad">First hostile line</Chip>}</div>
      {wide && <dl className="meta small">{Object.entries({ system: NAMES[e.asset_id] ?? e.asset_id, ...e.fields }).filter(([, v]) => v !== null && v !== "").map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt>{words(k)}</dt><dd className="mono break">{typeof v === "string" ? v : JSON.stringify(v)}</dd></div>)}</dl>}</li>; })}</ol></section>;
}

function Verdict({ c, r, onAgain }: { c: Case; r: Graded; onAgain: () => void }) {
  const word = r.score >= 90 ? "Outstanding." : r.score >= 70 ? "Well read." : r.score >= 40 ? "Partly right." : "This one got away.";
  return <section className="card stack verdictcard" aria-label="Your result"><div className="row between"><div><h2>{word}</h2><p className="muted small">It took {r.minutes < 1 ? "less than a minute" : `${Math.round(r.minutes)} min`}{r.hints ? `, with ${plural(r.hints, "hint")}` : ", without a hint"}.</p></div><p className="huge" aria-label={`${r.score} points`}><Count value={r.score} /></p></div>
    <ul className="stack">{r.parts.map((p) => <li key={p.label} className="part"><span aria-hidden>{p.points === p.of ? <CircleCheck size={18} className="ok" /> : <CircleX size={18} className={p.points ? "warnc" : "no"} />}</span><div><div className="row between"><b>{p.label}</b><span className="mono small">{p.points}/{p.of}</span></div><p className="muted small">{p.right}</p></div></li>)}</ul>
    {["queued", "running"].includes(c.status) ? <p className="small muted" role="status">Now the detectors take their turn…</p> : <Link className="btn" to={`/lab?run=${c.id}`}>Watch how the defense handled it</Link>}<button className="btn primary" onClick={onAgain}>Next mystery</button></section>;
}

function Sheet({ c, k, start, mine }: { c: Case; k: Drills; start: string; mine: boolean }) {
  const [attack, setAttack] = useState(""), [first, setFirst] = useState(""), act = useAct(), can = useCan("investigate") && mine, line = c.events.find((e) => e.id === start);
  const send = (body: Record<string, string>) => act.mutate(() => post(`/lab/drills/${c.id}/answer`, body)), hint = useAct(), chosen = k.choices.find((x) => x.id === attack);
  return <section className="card stack sheet" aria-label="Your answer">{!mine && <Notice>{c.actor} started this one, so only they can answer it.</Notice>}
    <fieldset disabled={!can}><legend><i>1</i>What happened?</legend><div className="choices">{k.choices.map((x) => <label key={x.id} className="choice"><input type="radio" name="attack" checked={attack === x.id} onChange={() => setAttack(x.id)} /><span>{x.title}</span></label>)}</div>{chosen && <p className="small muted">{chosen.effect}</p>}</fieldset>
    <div className="stack s"><h3><i>2</i>Where did it begin?</h3>{line ? <p className="observed small"><b>{time(line.timestamp)}</b> {say(line, (id) => (id ? c.names[id] ?? id : "Someone")).text}</p> : <p className="small muted">Press the flag <Flag size={12} aria-hidden /> beside the first hostile line.</p>}</div>
    <fieldset disabled={!can}><legend><i>3</i>What would you do first?</legend><div className="stack s">{k.responses.map((x) => <label key={x.id} className="choice"><input type="radio" name="first" checked={first === x.id} onChange={() => setFirst(x.id)} /><span>{x.label}</span></label>)}</div></fieldset>
    <button className="btn primary" disabled={!can || !attack || !start || !first || act.isPending} title={attack && start && first ? undefined : "Answer all three first"} onClick={() => send({ attack, event_id: start, response: first })}>{act.isPending ? "Checking…" : "Check my answer"}</button>
    {c.hints.length > 0 && <ul className="stack s hints">{c.hints.map((h) => <li key={h}><Lightbulb size={15} aria-hidden /><span>{h}</span></li>)}</ul>}
    <div className="row between">{c.hints_left > 0 ? <button className="btn sm" disabled={!can || hint.isPending} onClick={() => hint.mutate(() => post(`/lab/drills/${c.id}/hint`))}>Get a hint (−{k.hint_cost})</button> : <span className="small faint">No hints left</span>}<button className="linkish small muted" disabled={!can || act.isPending} onClick={() => send({})}>Give up and show me</button></div></section>;
}

function Desk({ id, k, onAgain }: { id: string; k: Drills; onAgain: () => void }) {
  const q = useQuery({ queryKey: ["mystery", id], queryFn: () => api<Case>(`/lab/drills/${id}`), refetchInterval: (x) => (["queued", "running"].includes(x.state.data?.status ?? "queued") ? 900 : false) });
  return <Load q={q} height={640}>{(c) => (c.status === "failed" ? <Notice tone="bad">{c.error || "The lab could not stage this one."} <button className="linkish" onClick={onAgain}>Go back</button></Notice> : !c.events.length || (!c.result && c.status !== "solving") ? <section className="card"><div className="empty"><h3>Somebody is inside.</h3><p>The lab is writing the log. The detectors were told to keep quiet.</p><div className="sweep" aria-hidden /></div></section> : <Scenery key={c.id} c={c} k={k} onAgain={onAgain} />)}</Load>;
}

function Scenery({ c, k, onAgain }: { c: Case; k: Drills; onAgain: () => void }) {
  const [scene] = useState(() => new Scene()), [start, setStart] = useState(c.result?.answer.event_id ?? ""), [filter, setFilter] = useState(NONE), me = useMe(), solved = !!c.result;
  // Until there is an answer, every line looks the same: refused or not is a fact, hostile is a judgement.
  const beats = useMemo((): Beat[] => { const ms = Math.max(110, Math.min(420, 12_000 / c.events.length)); return c.events.map((e) => ({ key: e.id, at: e.timestamp, ...say(e, (id) => (id ? c.names[id] ?? id : "Someone")), tone: e.hostile ? "bad" : failed(e) ? "warn" : "", phase: "attack", ms, node: e.asset_id, act: "event", hostile: e.hostile, refused: failed(e) })); }, [c]);
  const p = useStory(scene, `${c.id}${solved ? ":solved" : ""}`, beats, solved);
  const labels: Label[] = [...scene.sites.map((s): Label => { const n = c.events.filter((e) => e.asset_id === s.id).length, bad = solved && c.events.some((e) => e.asset_id === s.id && e.hostile); return { id: s.id, name: NAMES[s.id]!, note: n ? plural(n, "line") : "Nothing logged", tone: bad ? "bad" : filter.node === s.id ? "brass" : "" }; }),
    { id: "core", name: "AegisAI", note: solved ? "Told what it was" : "Keeping quiet", tone: "brass" }, { id: "staff", name: solved ? "Staff" : "Everybody", note: solved ? "Normal work" : "Who is who?", tone: "" }, ...(solved ? [{ id: "intruder", name: "Intruder", note: plural(c.events.filter((e) => e.hostile).length, "line"), tone: "bad" } as Label] : [])];
  return <div className="grid"><div className="c8 stack"><section className="scene3d" aria-label="What the log shows"><Stage scene={scene} labels={labels} picked={filter.node} onPick={(n) => setFilter({ ...filter, node: NAMES[n] ? n : "" })} inset={ROOM} narrow={ROOM} /><div className="underscene panel"><Reel beats={beats} p={p} scene={scene} what="the log" /></div></section>
      <Log c={c} now={p.current?.key ?? ""} following={p.playing || !p.ended} start={start} setStart={setStart} filter={filter} setFilter={setFilter} open={c.status === "solving" && c.actor === me.email} /></div>
    <div className="c4 stack">{c.result ? <Verdict c={c} r={c.result} onAgain={onAgain} /> : <Sheet c={c} k={k} start={start} mine={c.actor === me.email} />}
      <p className="small faint">{solved ? "The hostile lines are marked in the log." : "Click a building to see only its lines. Press play to watch the log happen."}</p></div></div>;
}

export function Mystery() {
  const [p, setP] = useSearchParams(), act = useAct(), [resetting, setResetting] = useState(false), q = useQuery({ queryKey: ["drills"], queryFn: () => api<Drills>("/lab/drills") });
  return <Load q={q} height={560}>{(k) => { const id = p.get("case") ?? k.open; return <>{id ? <Desk id={id} k={k} onAgain={() => setP({ view: "mystery" })} /> : <Board k={k} busy={act.isPending} error={act.error?.message ?? ""} onReset={() => { act.reset(); setResetting(true); }} onStart={() => act.mutate(async () => { const made = await post<LabRun>("/lab/drills/mystery"); setP({ view: "mystery", case: made.id }); })} />}{resetting && <ResetDialog onClose={() => setResetting(false)} />}</>; }}</Load>;
}
