import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { Audit, Evidence, Incident } from "../api/types";
import { useCan, useLive } from "../app/session";
import { ActionCard, ExpiredPlan, useAct } from "../components/ActionCard";
import { AuditTable } from "../components/AuditTable";
import { DetectionList, EventTimeline } from "../components/Evidence";
import { FindingsPanel } from "../components/Findings";
import { Owner, Similar } from "../components/Ownership";
import { Replay } from "../range/Replay";
import { EdgeTable } from "../components/EdgeTable";
import { Seal } from "../components/motion";
import { Checks, Chip, Empty, Load, Notice, PageHead, ReasonModal, Severity, Status, Tabs, Thinking } from "../components/ui";
import { age, dateTime, duration, MODE, sentence, short, time, words } from "../utils/format";

const STEPS = [["Detected", ["NEW", "TRIAGED"]], ["Investigating", ["INVESTIGATING", "REOPENED", "PLAN_READY"]], ["Approval", ["AWAITING_APPROVAL"]], ["Executing", ["EXECUTING"]], ["Verifying", ["VERIFYING", "ROLLBACK_PENDING", "ROLLED_BACK", "CONTAINED", "FAILED"]], ["Resolved", ["RESOLVED"]]] as const;
const MANUAL = ["login_attack", "host_account_compromise", "repo_exposure", "host_inventory_change", "rule_match"];
const ACCEPT: Record<string, string> = { host_file_change: "The files as they are now become the approved version", repo_exposure: "The settings as they are now become the approved version", host_inventory_change: "The accounts, ports and startup items on that computer now become the approved list" };
const DIALOGS = {
  dismiss: ["Dismiss this incident", "Dismiss", "Dismissing does not repair anything. It records that no response is needed."],
  reopen: ["Reopen this incident", "Reopen", "Earlier evidence, plans and checks are kept."],
  confirm: ["Check that it worked", "Run the checks", "Write what you did. AegisAI then reads the real system again. If a check fails, the incident stays open."],
  accept: ["Accept this change", "Accept the change", "Do this only if you know who made the change and why."],
} as const;
/** The answer is counted per detector, so a noisy one can be recognized and tuned. */
const VERDICTS = [["false_alarm", "A false alarm", "Nothing bad happened. The detector was wrong."], ["expected", "Real, but planned", "Somebody did this on purpose, for example an update."], ["", "Something else", "Not counted for or against the detector."]] as const;
const TABS = [["overview", "Overview"], ["evidence", "Evidence"], ["relationships", "Relationships"], ["response", "Response and recovery"], ["audit", "Audit"]].map(([id, label]) => ({ id: id!, label: label! }));

/** A stage counts as done only if the incident really went through it. */
function Lifecycle({ status, passed }: { status: string; passed: string[] }) {
  const seen = new Set(["NEW", status, ...passed]);
  const at = STEPS.findIndex(([, s]) => (s as readonly string[]).includes(status));
  return <ol className="steps" aria-label="Lifecycle">{STEPS.map(([label, states], i) => {
    const been = states.some((s) => seen.has(s)), done = been && (i < at || status === "RESOLVED");
    return <li key={label} className={done ? "done" : i === at ? "now" : ""} aria-current={i === at ? "step" : undefined}>{label}{!been && i < at && <span className="small faint"> (skipped)</span>}</li>;
  })}</ol>;
}

export function IncidentPage() {
  const { id = "" } = useParams(), [params, setParams] = useSearchParams();
  const tab = TABS.find((t) => t.id === params.get("tab"))?.id ?? "overview", focus = params.get("event") ?? undefined;
  const go = (t: string, event?: string) => setParams(event ? { tab: t, event } : { tab: t }, { replace: true });
  const { last } = useLive(), can = useCan("investigate"), decide = useCan("respond");
  const [dialog, setDialog] = useState<"" | keyof typeof DIALOGS>(""), [note, setNote] = useState(""), [verdict, setVerdict] = useState("");
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => api<Incident>(`/incidents/${id}`), refetchInterval: 15_000 });
  const ev = useQuery({ queryKey: ["evidence", id], queryFn: () => api<Evidence>(`/incidents/${id}/evidence`) });
  const audit = useQuery({ queryKey: ["incident-audit", id], queryFn: () => api<{ items: Audit[] }>(`/incidents/${id}/audit`), enabled: tab === "audit" });
  const act = useAct();
  return <Load q={q} height={560}>{(i) => {
    const plan = i.plans[0], open = plan?.status === "open" && !plan.expired;
    const plannable = can && i.playbook.length > 0 && ["INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL"].includes(i.status);
    const canStart = ["NEW", "TRIAGED", "REOPENED", "INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL"].includes(i.status);
    const makePlan = (source: string) => act.mutate(() => post(`/incidents/${id}/plans`, { source }));
    const byHand = MANUAL.includes(i.incident_type), canAccept = decide && i.incident_type in ACCEPT && !["RESOLVED", "DISMISSED", "EXECUTING", "VERIFYING"].includes(i.status);
    const steps = i.finding?.retrieved.filter((r) => r.id.startsWith(i.finding!.body.recommendations[0]?.runbook_passage_id.split("@")[0] ?? "-") && /Contain|Recover/.test(r.section)) ?? [];
    const accept = canAccept && <Notice><b>Was this you?</b> If the change was planned, accept it. {ACCEPT[i.incident_type]}, and this incident closes.<div style={{ marginTop: 10 }}><button className="btn sm" onClick={() => setDialog("accept")}>Accept the change</button></div></Notice>;
    const response = byHand ? <div className="stack"><section className="card stack"><h2>Steps for you</h2><p className="muted">AegisAI does not change firewalls, passwords or GitHub settings. A person does, and then AegisAI checks the result.</p>{steps.length ? <ul className="stack">{steps.map((s) => <li key={s.id}><h3>{s.section}</h3><p className="muted">{s.text}</p></li>)}</ul> : <Link to="/playbooks">Read the playbook</Link>}
      {i.status === "INVESTIGATING" ? <div><button className="btn primary" disabled={!decide || act.isPending} onClick={() => setDialog("confirm")}>Check that it worked</button></div> : i.status === "FAILED" && <Notice tone="bad"><b>Not resolved yet.</b> See which check failed below. When you have dealt with it, reopen, investigate again and repeat the check.</Notice>}</section>{accept}</div> : <div className="stack">{accept}
      {i.status === "ROLLED_BACK" && <Notice tone="warn"><b>Rolled back, still unresolved.</b> The system is back in the state it had before the change. Reopen the incident and plan again.</Notice>}
      {plan ? <><div className="row between"><h2>Response plan</h2><span className="small muted">{plan.origin === "ai" ? "AI" : sentence(plan.origin)} plan, policy v{plan.policy_version}, {open ? `expires ${time(plan.expires_at)}` : plan.expired ? "expired" : plan.status}</span></div>{plan.expired && plannable && <ExpiredPlan incident={id} />}
        {plan.actions.map((a) => <ActionCard key={a.id} action={a} incidentStatus={i.status} planOpen={open} />)}</> : <div className="card"><Empty title="No response plan yet">{i.status === "NEW" ? "Investigate first, then choose how to respond." : i.playbook.length ? "Use the runbook steps that match this evidence." : "This incident does not call for an automatic change."}</Empty></div>}
      {plannable && <div className="row no-print">{!plan?.expired && <button className={`btn ${plan ? "" : "primary"}`} disabled={act.isPending} onClick={() => makePlan("runbook")}>{plan ? "Regenerate from runbook" : "Create plan from runbook"}</button>}{i.mode === "ai_assisted" && <button className="btn" disabled={act.isPending} onClick={() => makePlan("ai")}>Ask the AI planner{plan && " again"}</button>}</div>}</div>;
    const finals = i.checks.filter((c) => c.phase === "final" || c.phase === "containment" || c.phase === "rollback");
    return <><PageHead title={i.title} actions={<><Link className="btn" to={`/reports/${i.id}`}>Report</Link>{can && canStart && <button className={`btn ${["NEW", "TRIAGED", "REOPENED"].includes(i.status) ? "primary" : ""}`} disabled={act.isPending} onClick={() => act.mutate(() => post(`/incidents/${id}/investigate`))}>{i.finding ? "Investigate again" : "Investigate"}</button>}
        {can && ["RESOLVED", "DISMISSED", "CONTAINED", "FAILED", "ROLLED_BACK"].includes(i.status) && <button className={`btn ${i.status === "ROLLED_BACK" ? "primary" : ""}`} onClick={() => setDialog("reopen")}>Reopen</button>}
        {can && ["NEW", "TRIAGED", "INVESTIGATING", "PLAN_READY", "AWAITING_APPROVAL", "REOPENED"].includes(i.status) && <button className="btn ghost" onClick={() => setDialog("dismiss")}>Dismiss</button>}</>}>{i.impact}</PageHead>
      <div className="row" style={{ marginBottom: 20 }}><Severity level={i.severity} /><Status value={i.status} /><Chip>{MODE[i.mode]} mode</Chip><Chip>{sentence(i.source_type)} data</Chip><span className="mono faint">{i.ref}</span><span style={{ marginLeft: "auto" }}><Owner incident={i} /></span></div>
      <div style={{ marginBottom: 24 }}><Lifecycle status={i.status} passed={i.transitions.map((t) => t.to_status)} /></div>
      <Tabs tabs={TABS} value={tab} onChange={(t) => go(t)} />
      {tab === "overview" && ev.data?.systems && <Replay incident={i} evidence={ev.data} />}
      {tab === "overview" && <div className="grid"><div className="stack c7">
        <section className="card stack"><div className="row between"><h2>What is happening</h2><span className="muted">Next: {i.next_step.charAt(0).toLowerCase() + i.next_step.slice(1)}</span></div><p className="muted">{i.status_reason}</p><dl className="meta"><dt>Affected</dt><dd className="row tight">{i.assets.map((a) => <Link key={a.id} to={`/assets/${a.id}`}>{a.name}</Link>)}{i.identities.map((p) => <span key={p.id}>{p.name} ({p.status})</span>)}</dd><dt>Severity</dt><dd>{i.severity_reason}</dd><dt>First event</dt><dd>{dateTime(i.first_event_at)}, detected {duration((Date.parse(i.created_at) - Date.parse(i.first_event_at)) / 1000)} later</dd><dt>Contained</dt><dd>{i.contained_at ? `${duration((Date.parse(i.contained_at) - Date.parse(i.created_at)) / 1000)} after opening` : "Not yet"}</dd><dt>Resolved</dt><dd>{i.resolved_at ? dateTime(i.resolved_at) : "Not verified yet"}</dd></dl></section>
        {finals.length > 0 && <section className="card stack"><div className="row" style={{ gap: 16 }}>{i.status === "RESOLVED" && <Seal />}<h2>{i.status === "RESOLVED" ? "Why this is resolved" : "Verification"}</h2></div><Checks items={finals.slice(-8)} /></section>}
        {response}
        <section className="card"><div className="cardhead"><h2>Evidence</h2><button className="btn ghost sm" onClick={() => go("evidence")}>All evidence</button></div><Load q={ev}>{(d) => <EventTimeline events={d.events.slice(-6)} freshId={last?.incident_id === id ? d.events.at(-1)?.id : undefined} />}</Load></section></div>
        <div className="stack c5">{i.explaining && <Notice><Thinking label="The AI is still writing its explanation." />The plan does not wait for it, so you can already act.</Notice>}{i.finding ? <FindingsPanel finding={i.finding} onCite={(e) => go("evidence", e)} /> : <section className="card"><Empty title={i.status === "INVESTIGATING" ? "Investigation is running" : "Not investigated yet"}>{i.status === "INVESTIGATING" && <Thinking label="Reading the evidence…" />}{i.status === "NEW" && "The detectors opened this. Select Investigate to collect and explain the evidence."}</Empty></section>}
          <Similar id={i.id} />
          <section className="card stack"><h2>Analyst notes</h2>{i.notes.length === 0 && <p className="muted">No notes yet.</p>}{i.notes.map((n) => <div key={n.at}><p className="break">{n.text}</p><p className="small faint">{n.by}, {age(n.at)} ago</p></div>)}{can && <form className="stack s" onSubmit={(e) => { e.preventDefault(); act.mutate(() => post(`/incidents/${id}/notes`, { text: note }), { onSuccess: () => setNote("") }); }}><label className="field"><span>Add a note</span><textarea className="input" value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} /></label><div><button className="btn sm" disabled={!note.trim() || act.isPending}>Save note</button></div></form>}</section></div></div>}
      {tab === "evidence" && <Load q={ev}>{(d) => <div className="grid"><section className="card c7"><h2 style={{ marginBottom: 14 }}>Event timeline</h2><EventTimeline events={d.events} focus={focus} /></section><section className="card c5"><h2 style={{ marginBottom: 14 }}>Detections</h2><DetectionList items={d.detections} /></section></div>}</Load>}
      {tab === "relationships" && <EdgeTable incidentId={i.id} />}
      {tab === "response" && <div className="grid"><div className="c7">{response}</div><div className="stack c5"><section className="card stack"><h2>Status history</h2><ol className="timeline">{i.transitions.map((t) => <li key={t.id} className={t.to_status === "RESOLVED" ? "good" : ["FAILED", "ROLLBACK_PENDING"].includes(t.to_status) ? "bad" : ""}><time>{time(t.at)}</time><span className="dot" /><div className="body"><b style={{ fontWeight: 500 }}>{sentence(t.to_status)}</b><div className="small muted">{t.reason}</div><div className="small faint">{t.actor}</div></div></li>)}</ol></section>
        {i.run && <section className="card stack"><h2>Lab state</h2><dl className="meta"><dt>Scenario</dt><dd>{i.run.scenario}, seed {i.run.seed}</dd><dt>Before run</dt><dd className="mono">{short(i.run.before_hash)}</dd><dt>After run</dt><dd className="mono">{short(i.run.after_hash)}</dd></dl></section>}
        {i.plans.length > 1 && <section className="card stack"><h2>Earlier plans</h2><ul className="stack s">{i.plans.slice(1).map((p) => <li key={p.id} className="muted">{dateTime(p.created_at)}: {p.status}, {p.actions.map((a) => `${a.title} (${words(a.status)})`).join(", ") || "no actions"}</li>)}</ul></section>}</div></div>}
      {tab === "audit" && <Load q={audit}>{(d) => <section className="card flush"><AuditTable items={d.items} /></section>}</Load>}
      {dialog && <ReasonModal title={DIALOGS[dialog][0]} confirm={DIALOGS[dialog][1]} danger={dialog === "dismiss"} busy={act.isPending} onClose={() => setDialog("")} onSubmit={(reason) => act.mutate(() => post(`/incidents/${id}/${dialog}`, { reason, ...(dialog === "dismiss" ? { verdict } : {}) }), { onSettled: () => setDialog("") })}><p className="muted">{DIALOGS[dialog][2]}</p>{dialog === "dismiss" && <fieldset className="plainset"><legend>What was it?</legend>{VERDICTS.map(([v, label, detail]) => <label key={v} className="choice"><input type="radio" name="verdict" checked={verdict === v} onChange={() => setVerdict(v)} /><span>{label}<br /><span className="small faint">{detail}</span></span></label>)}</fieldset>}</ReasonModal>}
    </>;
  }}</Load>;
}
