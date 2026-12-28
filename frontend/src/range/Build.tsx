import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, CircleCheck, CircleX, Moon, Plus, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { api, ApiError, post } from "../api/client";
import type { Drills, LabRun, LabRunDetail, Mode, Move, Paged, Report, RuleDraft, Scenarios, Step } from "../api/types";
import { DEMO } from "../app/demo";
import { useCan } from "../app/session";
import { useAct } from "../components/ActionCard";
import { Load } from "../components/ui";
import { duration, plural } from "../utils/format";
import { keep, kept } from "../utils/keep";
import { aimsOf } from "./company";
import { Arm, seedOf } from "./Library";
import { Live, resetLab, ResetDialog } from "./Live";

const SAVED = "aegis-attack";
const fresh = (m: Move): Step => ({ move: m.id, ...Object.fromEntries(m.params.map((p) => [p.name, p.start])) });
/** Steps kept from an earlier visit are used only if every move and number is still one the lab knows. */
export function restore(text: string | null, moves: Move[], most: number): Step[] | null {
  try {
    const steps = JSON.parse(text ?? "") as Step[];
    const ok = Array.isArray(steps) && steps.length > 0 && steps.length <= most && steps.every((s) => { const m = moves.find((x) => x.id === s.move); return m && Object.keys(s).length === m.params.length + 1 && m.params.every((p) => Number.isInteger(s[p.name]) && Number(s[p.name]) >= p.min && Number(s[p.name]) <= p.max); });
    return ok ? steps : null;
  } catch { return null; }
}
/** The database gives the parts of a step back in another order. */
const plain = (steps: Step[]) => JSON.stringify(steps.map((s) => Object.entries(s).sort(([a], [b]) => a.localeCompare(b))));
export const same = (a: Step[] | null | undefined, b: Step[]) => !!a && plain(a) === plain(b);

function Outcome({ step, onRule, busy }: { step: Report["steps"][number]; onRule: (r: RuleDraft) => void; busy: boolean }) {
  const can = useCan("respond");
  if (step.quiet) return null;
  if (step.caught_by.length) return <p className="outcome ok"><CircleCheck size={15} aria-hidden /><span>Caught by {step.caught_by.map((c) => (c.own ? `your rule “${c.title}”` : c.title.charAt(0).toLowerCase() + c.title.slice(1))).join(" and ")}</span></p>;
  return <div className="outcome no"><CircleX size={15} aria-hidden /><div><b>Nobody noticed.</b> <span className="muted">{step.tip}</span>{step.rule && !DEMO && <button className="btn sm" disabled={!can || busy} title={can ? "Adds the rule, resets the lab and runs the same attack again" : "Needs the responder role"} onClick={() => onRule(step.rule!)}>{busy ? "Trying again…" : "Add a rule for this and try again"}</button>}</div></div>;
}

function Chain({ steps, moves, report, set, busy, onRule }: { steps: Step[]; moves: Move[]; report: Report | null; set: (s: Step[]) => void; busy: boolean; onRule: (r: RuleDraft) => void }) {
  const swap = (i: number, by: number) => { const n = [...steps]; [n[i], n[i + by]] = [n[i + by]!, n[i]!]; set(n); };
  return <ol className="chain">{steps.map((s, i) => { const m = moves.find((x) => x.id === s.move)!, seen = report?.steps[i]; return <li key={i} className={seen && !seen.quiet ? (seen.caught_by.length ? "caught" : "missed") : ""}>
    <div className="row between" style={{ flexWrap: "nowrap" }}><h3>{m.id === "wait" && <Moon size={14} aria-hidden />}{m.label}</h3>{!DEMO && <span className="row tight tools"><button className="btn ghost icon sm" aria-label={`Move “${m.label}” earlier`} disabled={i === 0} onClick={() => swap(i, -1)}><ArrowUp size={14} /></button><button className="btn ghost icon sm" aria-label={`Move “${m.label}” later`} disabled={i === steps.length - 1} onClick={() => swap(i, 1)}><ArrowDown size={14} /></button><button className="btn ghost icon sm" aria-label={`Remove “${m.label}”`} onClick={() => set(steps.filter((_, n) => n !== i))}><Trash2 size={14} /></button></span>}</div>
    {m.params.map((p) => <label key={p.name} className="dialrow"><span className="small muted">{s[p.name]} {p.unit}</span><input type="range" min={p.min} max={p.max} value={Number(s[p.name])} disabled={DEMO} aria-label={`${m.label}: ${p.unit}`} onChange={(e) => set(steps.map((x, n) => (n === i ? { ...x, [p.name]: Number(e.target.value) } : x)))} /></label>)}
    {seen && <Outcome step={seen} busy={busy} onRule={onRule} />}</li>; })}</ol>;
}

/** The reader plans the intrusion. The same detectors, planner and gateway as always meet it. */
export function Build({ d, tabs }: { d: Scenarios; tabs: ReactNode }) {
  const q = useQuery({ queryKey: ["drills"], queryFn: () => api<Drills>("/lab/drills") });
  return <Load q={q} height={700}>{(k) => <Builder d={d} k={k} tabs={tabs} />}</Load>;
}

function Builder({ d, k, tabs }: { d: Scenarios; k: Drills; tabs: ReactNode }) {
  const [p, setP] = useSearchParams(), act = useAct(), [steps, setSteps] = useState<Step[]>(() => (DEMO ? null : restore(kept(SAVED), k.moves, k.max_steps)) ?? k.presets[0]!.steps);
  const [mode, setMode] = useState<Mode>("rule_only"), [seed, setSeed] = useState("1"), [adding, setAdding] = useState(false), [resetting, setResetting] = useState(false), [launched, setLaunched] = useState(""), [loaded, setLoaded] = useState(""), [before, setBefore] = useState<{ seen: number; total: number } | null>(null), [suspense, setSuspense] = useState(false);
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Paged<LabRun>>("/lab/runs?size=12") }), id = p.get("run") ?? runs.data?.items.find((r) => r.scenario === "CUSTOM" && (!DEMO || same(r.steps, steps)))?.id ?? "";
  const run = useQuery({ queryKey: ["run", id], queryFn: () => api<LabRunDetail>(`/lab/runs/${id}`), enabled: !!id });
  // An attack opened by its address or from the history brings its own plan along, once.
  const linked = p.get("run"), plan = linked && run.data?.id === linked ? run.data.steps : null;
  if (linked && plan && loaded !== linked) { setLoaded(linked); setSteps(plan); }
  const set = (s: Step[]) => { setSteps(s); keep(SAVED, JSON.stringify(s)); }, aims = useMemo(() => aimsOf(steps.map((s) => k.moves.find((m) => m.id === s.move)?.node ?? "")), [steps, k.moves]);
  // While the attack still plays, the verdict would give the ending away.
  const report = !suspense && run.data?.report && same(run.data.steps, steps) ? run.data.report : null, blocked = act.error instanceof ApiError && act.error.code === "lab_busy" ? act.error.message : null;
  const start = async () => { const made = await post<LabRun>("/lab/drills/custom", { steps, mode, seed: seedOf(seed) }); setLaunched(made.id); setP({ view: "build", run: made.id }); };
  const launch = () => { setBefore(null); act.mutate(start); };
  const again = (rule: RuleDraft) => { const was = report && { seen: report.seen, total: report.total }; act.mutate(async () => { await post("/rules", { ...rule, severity: "medium", technique: null, opens_incident: true }); await resetLab(); setBefore(was); await start(); }); };
  const working = steps.some((s) => s.move !== "wait"), add = (m: Move) => { set([...steps, fresh(m)]); setAdding(false); };
  const left = <aside className="r-ops panel" aria-label="Build an attack"><div className="presets" role="group" aria-label="Start from a plan">{k.presets.map((x) => <button key={x.id} className="btn sm" title={x.why} aria-pressed={same(x.steps, steps)} onClick={() => { set(x.steps); if (DEMO) setP({ view: "build" }); }}>{x.name}</button>)}</div>
    <div className="scens">{report && <div className="verdict" role="status"><b>{report.seen} of {report.total}</b> <span>steps noticed.{before && ` Last time: ${before.seen} of ${before.total}.`} {report.first_alert_s === null ? "No alarm at all." : `First alarm after ${duration(report.first_alert_s)}.`}</span></div>}
      <Chain steps={steps} moves={k.moves} report={report} set={set} busy={act.isPending} onRule={again} />
      {!DEMO && steps.length < k.max_steps && <div className="adder"><button className="btn sm" aria-expanded={adding} onClick={() => setAdding(!adding)}><Plus size={14} aria-hidden />Add a step</button>{adding && <ul>{k.moves.map((m) => <li key={m.id}><button onClick={() => add(m)}><b>{m.label}</b><span className="small muted">{m.detail}</span></button></li>)}</ul>}</div>}
      {DEMO && <p className="small faint">These plans were recorded. Run AegisAI yourself to change the steps.</p>}</div>
    <Arm d={d} mode={mode} setMode={setMode} seed={seed} setSeed={setSeed} blocked={blocked} busy={act.isPending || !working} onReset={() => { act.reset(); setResetting(true); }} onFire={launch} label="Launch your attack" /></aside>;
  const extra = (node: string) => { const list = k.moves.filter((m) => aimsOf([m.node]).includes(node)); return list.length > 0 && !DEMO && <div className="stack s"><h3>What an intruder could do here</h3>{list.map((m) => <button key={m.id} className="evrow" disabled={steps.length >= k.max_steps} onClick={() => add(m)}><span><span className="title">{m.label}</span><br /><span className="small muted">{m.detail}</span></span><Plus size={16} aria-label="Add this step" /></button>)}</div>; };
  return <><Live d={d} tabs={tabs} id={id} fresh={launched === id} onRun={(run) => { setLaunched(""); setP({ view: "build", run }); }} aims={aims} effect={`${plural(steps.length, "step")} that you chose yourself.`} left={left} empty="Put steps together, then hold the launch button." extra={extra} onReset={() => setResetting(true)} pick={(r) => r.scenario === "CUSTOM"} onSuspense={setSuspense} />
    {resetting && <ResetDialog onClose={() => setResetting(false)} />}</>;
}
