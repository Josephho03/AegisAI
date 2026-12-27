import { useQuery } from "@tanstack/react-query";
import { Pause, Play, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { LabRun, LabRunDetail, LabState, Mode, Paged, Scenarios } from "../api/types";
import { useCan, useLab, useLive } from "../app/session";
import { useAct } from "../components/ActionCard";
import { EventTimeline } from "../components/Evidence";
import { SwitchSpace } from "../components/Spaces";
import { Chip, Empty, Load, Modal, Notice, PageHead, Segmented, Status } from "../components/ui";
import { dateTime, MODE, readable, sentence, short, time } from "../utils/format";

function Topology({ state }: { state: LabState }) {
  const files = Object.values(state.files), odd = state.accounts.filter((a) => a.status !== "active").length;
  const extra = Object.entries(state.acl).flatMap(([d, who]) => who.filter((w) => !state.approved_acl[d]?.includes(w)));
  const nodes = [["Sample portal", files.filter((f) => f.fixture_id === "cfg-portal").every((f) => f.matches_baseline), "Config matches", "Config drifted"], ["Identity service", !odd, "4 accounts active", `${odd} suspended`], ["Document store", files.filter((f) => f.fixture_id !== "cfg-portal").every((f) => f.matches_baseline) && !extra.length, "Files and access approved", extra.length ? "Unapproved reader" : "Document altered"], ["Help-desk inbox", true, "Untrusted text", ""]] as const;
  return <div className="topo"><div className="zone"><h3>Isolated lab</h3>{nodes.map(([name, ok, good, bad]) => <div key={name} className="node"><span>{name}</span><Chip tone={ok ? "good" : "warn"}>{ok ? good : bad}</Chip></div>)}</div><div className="link" aria-hidden />
    <div className="zone"><h3>AegisAI</h3><div className="node">Detect and explain</div><div className="node">Policy gateway</div><div className="node">Your approval</div></div><div className="link" aria-hidden /><div className="zone"><h3>Back to the lab</h3><div className="node">Executor: may change</div><div className="node">Verifier: read only</div></div></div>;
}

function StateTable({ state }: { state: LabState }) {
  return <div className="grid"><div className="c6"><h3 style={{ marginBottom: 8 }}>Files</h3><ul className="stack s">{Object.values(state.files).map((f) => <li key={f.fixture_id} className="row between"><span>{f.file}<br /><span className="mono faint">{short(f.hash)}</span></span><Chip tone={f.matches_baseline ? "good" : "bad"}>{f.matches_baseline ? "Approved" : "Changed"}</Chip></li>)}</ul></div>
    <div className="c6"><h3 style={{ marginBottom: 8 }}>Accounts</h3><ul className="stack s">{state.accounts.map((a) => <li key={a.id} className="row between"><span>{a.name}{!state.approved_acl["doc-payroll"]?.includes(a.id) && state.acl["doc-payroll"]?.includes(a.id) && <><br /><span className="small no">Unapproved payroll access</span></>}</span><Status value={a.status} /></li>)}</ul></div></div>;
}

function Replay({ run }: { run: LabRunDetail }) {
  const [at, setAt] = useState(run.events.length), [playing, setPlaying] = useState(false), [speed, setSpeed] = useState("1");
  useEffect(() => setAt(run.events.length), [run.id, run.events.length]);
  useEffect(() => {
    if (!playing) return;
    if (at >= run.events.length) { setPlaying(false); return; }
    const t = setTimeout(() => setAt(at + 1), 700 / Number(speed));
    return () => clearTimeout(t);
  }, [playing, at, speed, run.events.length]);
  return <div className="stack"><div className="row"><button className="btn" onClick={() => { if (!playing && at >= run.events.length) setAt(0); setPlaying(!playing); }}>{playing ? <Pause size={15} aria-hidden /> : <Play size={15} aria-hidden />}{playing ? "Pause" : "Replay events"}</button><Segmented label="Speed" value={speed} onChange={setSpeed} options={[{ id: "1", label: "1×" }, { id: "2", label: "2×" }, { id: "4", label: "4×" }]} /><span className="small muted">{at} of {run.events.length}. A replay reads stored events and changes nothing.</span></div>
    <div className="progress" aria-hidden><i style={{ width: `${run.events.length ? (at / run.events.length) * 100 : 0}%` }} /></div><EventTimeline events={run.events.slice(0, at)} freshId={playing ? run.events[at - 1]?.id : undefined} /></div>;
}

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

export function Lab() {
  return useLab() ? <LabPage /> : <><PageHead title="Defense lab" /><div className="card"><SwitchSpace to="lab">Staged attacks only ever run against the pretend company.</SwitchSpace></div></>;
}

function LabPage() {
  const [p, setP] = useSearchParams(), can = useCan("lab"), { last } = useLive();
  const [scenario, setScenario] = useState("LAB-02"), [mode, setMode] = useState<Mode>("ai_assisted"), [seed, setSeed] = useState("1"), [fail, setFail] = useState(false), [resetting, setResetting] = useState(false);
  const q = useQuery({ queryKey: ["lab"], queryFn: () => api<Scenarios>("/lab/scenarios"), refetchInterval: 10_000 });
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Paged<LabRun>>("/lab/runs?size=8") });
  const id = p.get("run") ?? runs.data?.items[0]?.id ?? "";
  const run = useQuery({ queryKey: ["run", id], queryFn: () => api<LabRunDetail>(`/lab/runs/${id}`), enabled: !!id, refetchInterval: (x) => (["queued", "running"].includes(x.state.data?.status ?? "") ? 1000 : false) });
  const act = useAct();
  return <><PageHead title="Defense lab" actions={<button className="btn" disabled={!can} title={can ? undefined : "Needs the responder role"} onClick={() => setResetting(true)}><RotateCcw size={15} aria-hidden />Reset lab</button>}>Safe, predefined changes to files and accounts that exist only in this lab. All people and data are fictional.</PageHead>
    <Load q={q} height={600}>{(d) => { const chosen = d.items.find((s) => s.id === scenario)!, m = d.modes.find((x) => x.id === mode)!; return <div className="stack l">{d.error && <Notice tone="bad"><b>The lab is offline.</b> {d.error}</Notice>}
      <section className="stack" aria-label="Choose a scenario"><div className="grid">{d.items.map((s) => <div key={s.id} className="c3"><button className="card scen" style={{ height: "100%" }} aria-pressed={s.id === scenario} onClick={() => { setScenario(s.id); if (!s.can_fail) setFail(false); }}><span className="row between"><span className="mono faint">{s.id}</span>{s.busy && <Chip tone="warn">In use</Chip>}</span><h2>{s.title}</h2><span className="muted">{s.effect}</span></button></div>)}</div></section>
      <section className="card stack"><div className="row between start"><div><h2>{chosen.title}</h2><dl className="meta" style={{ marginTop: 10 }}><dt>Expected response</dt><dd>{chosen.response}</dd><dt>Proof of recovery</dt><dd>{chosen.verification}</dd></dl></div></div>
        <div className="row"><Segmented label="Protection mode" value={mode} onChange={setMode} options={d.modes.map((x) => ({ id: x.id, label: x.label }))} /><label className="row tight"><span className="muted">Seed</span><input className="input" style={{ width: 82 }} type="number" min={1} max={9999} value={seed} onChange={(e) => setSeed(e.target.value)} /></label></div><p className="muted">{m.detail}</p>
        {chosen.can_fail && <label className="check"><input type="checkbox" checked={fail} onChange={(e) => setFail(e.target.checked)} /><span>Make the first restore fail its checks, to see the rollback</span></label>}
        {chosen.busy && <Notice tone="warn">{chosen.busy}</Notice>}
        <div className="row"><button className="btn primary" disabled={!can || !!chosen.busy || act.isPending || !!d.error} onClick={() => act.mutate(async () => { const r = await post<LabRun>("/lab/runs", { scenario, mode, seed: Math.min(9999, Math.max(1, Number(seed) || 1)), inject_failure: fail }); setP({ run: r.id }); })}>Run {scenario}</button>{!can && <span className="small faint">Your role can watch the lab but not run it.</span>}</div></section>
      {d.state && <section className="card stack l"><div className="row between"><h2>Lab right now</h2><span className="mono faint">state {short(d.state.state_hash)}</span></div><Topology state={d.state} /><StateTable state={d.state} /></section>}
      <div className="grid"><section className="card c8 stack"><div className="row between"><h2>{run.data ? `${run.data.scenario} run` : "Run"}</h2>{run.data && <span className="row tight"><Chip tone={run.data.status === "completed" ? "good" : run.data.status === "failed" ? "bad" : "info"}>{run.data.status === "completed" ? "Staged" : sentence(run.data.status)}</Chip><Chip>{MODE[run.data.mode]}</Chip></span>}</div>
        {!id ? <Empty title="No runs yet">Choose a scenario above and run it.</Empty> : <Load q={run}>{(r) => <>{r.error && <Notice tone="bad">{r.error}</Notice>}{r.incident && <Notice tone={r.incident.status === "RESOLVED" ? "good" : r.incident.status === "ROLLBACK_PENDING" ? "bad" : "warn"}><b>{r.incident.ref}: {sentence(r.incident.status)}.</b> <Link to={`/incidents/${r.incident.id}`}>{r.incident.status === "AWAITING_APPROVAL" ? "Review the response" : "Open the incident"}</Link></Notice>}
          <dl className="meta"><dt>Lab state</dt><dd className="mono">{short(r.before_hash)} → {short(r.after_hash)}</dd></dl><h3>Pipeline</h3><ol className="timeline">{r.timeline.map((a) => <li key={a.id} className={`${a.kind === "policy.denied" || a.kind === "job.failed" ? "bad" : a.message.includes("RESOLVED") || a.kind === "verification" ? "good" : ""} ${a.id === last?.id ? "fresh" : ""}`}><time>{time(a.at)}</time><span className="dot" /><div className="body">{readable(a.message)}</div></li>)}</ol>{r.events.length > 0 && <><h3>Events the lab produced</h3><Replay run={r} /></>}</>}</Load>}</section>
        <section className="card c4 stack" style={{ alignSelf: "start" }}><h2>Recent runs</h2>{runs.data?.items.length ? <ul className="stack s">{runs.data.items.map((r) => <li key={r.id}><button className="evrow" aria-current={r.id === id} onClick={() => setP({ run: r.id })}><span><span className="title">{r.scenario}</span> <span className="muted">{MODE[r.mode]}, seed {r.seed}{r.inject_failure && ", failure drill"}</span><br /><span className="small faint">{dateTime(r.created_at)}</span></span>{r.id === id && <Chip tone="info">Shown</Chip>}</button></li>)}</ul> : <p className="muted">None yet.</p>}</section></div></div>; }}</Load>
    {resetting && <Modal title="Reset the lab" onClose={() => setResetting(false)}><p>This restores the lab's files, accounts and access lists, and dismisses open lab incidents. Audit history and finished incidents are kept.</p><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={() => setResetting(false)}>Cancel</button><button className="btn danger" disabled={act.isPending} onClick={() => act.mutate(resetLab, { onSettled: () => setResetting(false) })}>{act.isPending ? "Resetting…" : "Reset lab"}</button></div></Modal>}</>;
}
