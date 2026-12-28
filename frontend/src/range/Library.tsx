import { useQuery } from "@tanstack/react-query";
import { CircleCheck } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { LabRun, LabRunDetail, Mode, Paged, Scenario, Scenarios } from "../api/types";
import { DEMO } from "../app/demo";
import { useCan } from "../app/session";
import { useAct } from "../components/ActionCard";
import { Notice, Segmented } from "../components/ui";
import { aimsOf } from "./company";
import { HoldButton } from "./HoldButton";
import { Live, ResetDialog } from "./Live";

export const groups = <T extends { group: string }>(items: T[]) => [...new Set(items.map((s) => s.group))].map((g) => [g, items.filter((s) => s.group === g)] as const);

/** Who defends, and the button that starts it. Shared by the ready-made attacks and the ones a person builds. */
export function Arm({ d, mode, setMode, seed, setSeed, blocked, busy, onReset, onFire, label, children }: { d: Scenarios; mode: Mode; setMode: (m: Mode) => void; seed: string; setSeed: (s: string) => void; blocked: string | null; busy: boolean; onReset: () => void; onFire: () => void; label: string; children?: ReactNode }) {
  const can = useCan("lab"), modes = d.modes.filter((x) => !DEMO || x.id === mode), m = modes.find((x) => x.id === mode) ?? modes[0]!; // each demo attack was recorded in one mode
  return <div className="arm">{modes.length > 1 && <Segmented label="Protection mode" value={mode} onChange={setMode} options={modes.map((x) => ({ id: x.id, label: x.label }))} />}<p className="small muted">{m.detail}</p>
    {(!DEMO || children) && <div className="row between">{!DEMO && <label className="row tight" title="The same number gives exactly the same attack"><span className="small muted">Seed</span><input className="input" style={{ width: 74, minHeight: 30, padding: "3px 8px" }} type="number" min={1} max={9999} value={seed} onChange={(e) => setSeed(e.target.value)} /></label>}{children}</div>}
    {d.error ? <Notice tone="bad"><b>The lab is offline.</b> {d.error}</Notice> : blocked ? <Notice tone="warn">{blocked}{can && <> <button className="linkish" onClick={onReset}>Reset lab</button></>}</Notice> : null}
    <HoldButton disabled={!can || !!blocked || busy || !!d.error} title={can ? undefined : "Needs the responder role"} onFire={onFire}>{label}</HoldButton>{!can && <span className="small faint">Your role can watch the lab but not run it.</span>}</div>;
}
export const seedOf = (text: string) => Math.min(9999, Math.max(1, Number(text) || 1));

/** Twelve attacks that really happened to somebody, staged against the pretend company. */
export function Library({ d, tabs }: { d: Scenarios; tabs: ReactNode }) {
  const [p, setP] = useSearchParams(), act = useAct(), wanted = p.get("attack"), named = (id?: string | null) => d.items.find((s) => s.id === id);
  const [mode, setMode] = useState<Mode>("ai_assisted"), [seed, setSeed] = useState("1"), [fail, setFail] = useState(false), [resetting, setResetting] = useState(false), [launched, setLaunched] = useState("");
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Paged<LabRun>>("/lab/runs?size=12") }), mine = (r: LabRun) => r.status !== "solving" && r.scenario !== "CUSTOM";
  const id = p.get("run") ?? runs.data?.items.find(mine)?.id ?? "", shown = useQuery({ queryKey: ["run", id], queryFn: () => api<LabRunDetail>(`/lab/runs/${id}`), enabled: !!id });
  // Without a choice in the address, the attack that is on the screen is the chosen one.
  const chosen = named(wanted) ?? named(shown.data?.scenario) ?? named("LAB-05") ?? d.items[0]!, aims = useMemo(() => aimsOf(chosen.nodes), [chosen]), beaten = d.items.filter((s) => s.beaten).length;
  // The list is longer than its box: keep the chosen attack in sight without moving the page.
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => { const box = list.current, on = box?.querySelector<HTMLElement>('[aria-pressed="true"]'); if (!box || !on) return; const from = on.offsetTop - box.offsetTop; if (from < box.scrollTop || from + on.offsetHeight > box.scrollTop + box.clientHeight) box.scrollTop = from - box.clientHeight / 2; }, [chosen.id]);
  const go = (next: Record<string, string>) => setP({ ...(p.get("run") ? { run: p.get("run")! } : {}), attack: chosen.id, ...next });
  const choose = (s: Scenario) => { go({ attack: s.id }); if (!s.can_fail) setFail(false); };
  const launch = () => act.mutate(async () => { const made = await post<LabRun>("/lab/runs", { scenario: chosen.id, mode, seed: seedOf(seed), inject_failure: fail }); setLaunched(made.id); go({ run: made.id }); });
  const left = <aside className="r-ops panel" aria-label="Choose an attack"><p className="small muted score"><span>{beaten ? `${beaten} of ${d.items.length} beaten` : `${d.items.length} attacks to beat`}</span><span className="pips" aria-hidden>{d.items.map((s) => <i key={s.id} className={s.beaten ? "on" : ""} />)}</span></p>
    <div className="scens" ref={list}>{groups(d.items).map(([g, list]) => <section key={g}><h3>{g}</h3><ul>{list.map((s) => <li key={s.id}><button className="scen" aria-pressed={s.id === chosen.id} onClick={() => choose(s)}><span className="mono">{s.id}</span><b>{s.title}</b>{s.busy ? <span className="inuse">Not ready</span> : s.beaten && <CircleCheck size={15} className="ok" aria-label="Beaten" />}</button></li>)}</ul></section>)}</div>
    <div className="brief"><p>{chosen.effect}</p>{chosen.case && <details key={chosen.id}><summary>It really happened</summary><p>{chosen.case} <a href={chosen.case_url} target="_blank" rel="noreferrer">Read more</a></p></details>}<ul className="row tight" aria-label="Techniques">{chosen.techniques.map((t) => <li key={t.id}><a className="tech" href={t.url} target="_blank" rel="noreferrer" title={t.name}>{t.id}</a></li>)}</ul></div>
    <Arm d={d} mode={mode} setMode={setMode} seed={seed} setSeed={setSeed} blocked={chosen.busy} busy={act.isPending} onReset={() => setResetting(true)} onFire={launch} label={`Launch ${chosen.id}`}>{chosen.can_fail && <label className="check small"><input type="checkbox" checked={fail} onChange={(e) => setFail(e.target.checked)} /><span>Break the first repair</span></label>}</Arm></aside>;
  const extra = (node: string) => { const list = d.items.filter((s) => aimsOf(s.nodes).includes(node)); return list.length > 0 && <div className="stack s"><h3>Attacks on this system</h3><div className="row tight">{list.map((s) => <button key={s.id} className="btn sm" aria-pressed={s.id === chosen.id} onClick={() => choose(s)}>{s.title}</button>)}</div></div>; };
  return <><Live d={d} tabs={tabs} id={id} fresh={launched === id} onRun={(run) => { setLaunched(""); go({ run, attack: runs.data?.items.find((r) => r.id === run)?.scenario ?? chosen.id }); }} aims={aims} effect={chosen.effect} left={left} empty="Choose an attack, then hold the launch button." extra={extra} onReset={() => setResetting(true)} pick={(r) => r.scenario !== "CUSTOM"} />
    {resetting && <ResetDialog onClose={() => setResetting(false)} />}</>;
}
