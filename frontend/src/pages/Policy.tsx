import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, post } from "../api/client";
import type { Decision, IncidentRow, Paged, Playbook, Policies as Data, PolicySettings, Spec } from "../api/types";
import { useCan, useLab } from "../app/session";
import { useAct } from "../components/ActionCard";
import { Checks, Chip, Empty, Load, Notice, PageHead, ReasonModal } from "../components/ui";
import { dateTime, sentence } from "../utils/format";

export function Playbooks() {
  const q = useQuery({ queryKey: ["playbooks"], queryFn: () => api<{ items: Playbook[] }>("/playbooks") }), { hash } = useLocation();
  const [id, setId] = useState(hash.slice(1));
  useEffect(() => { if (hash) setId(hash.slice(1)); }, [hash]);
  return <><PageHead title="Playbooks">Versioned guidance that the detectors, the AI and people all cite. The actions are typed; there is no script to edit.</PageHead>
    <Load q={q} height={420}>{({ items }) => { const b = items.find((x) => x.id === id) ?? items[0]; if (!b) return <Empty title="No playbooks are loaded" />; return <div className="grid"><nav className="card c4 stack s" aria-label="Playbooks" style={{ alignSelf: "start", padding: 10 }}>{items.map((x) => <button key={x.id} className={`btn ghost`} aria-current={x.id === b.id} style={{ justifyContent: "flex-start", textAlign: "left", whiteSpace: "normal", ...(x.id === b.id ? { background: "var(--surface-raised)", color: "var(--text)" } : {}) }} onClick={() => setId(x.id)}><span className="mono faint">{x.id}</span>{x.title}</button>)}</nav>
      <article className="stack c8"><section className="card stack l"><div className="row between"><h2>{b.title}</h2><span className="small faint mono">v{b.version} · {b.content_hash.slice(0, 10)}</span></div>{b.passages.map((s) => <div key={s.id}><h3>{s.section}</h3><p className="muted" style={{ maxWidth: "76ch", marginTop: 4 }}>{s.text}</p></div>)}</section>
        {b.actions.map((a) => <SpecCard key={a.action_type} spec={a} />)}</article></div>; }}</Load></>;
}

function SpecCard({ spec }: { spec: Spec }) {
  return <section className="card stack s"><div className="row between"><h3>{spec.title}</h3><Chip tone="warn">Needs approval</Chip></div><p>{spec.effect}</p><dl className="meta"><dt>Type</dt><dd className="mono">{spec.action_type}</dd><dt>Before</dt><dd>{spec.preconditions.join(". ")}</dd><dt>Checks</dt><dd>{spec.checks.join(". ")}</dd><dt>Rollback</dt><dd>{spec.rollback}</dd></dl></section>;
}

const PEOPLE = { "acct-devin": "Devin Okafor", "acct-imani": "Imani Castell", "acct-lena": "Lena Park", "acct-mara": "Mara Ellison", "acct-noor": "Noor Haddad", "acct-priya": "Priya Raman", "acct-support2": "Support Two", "acct-theo": "Theo Lindqvist", "acct-svc-report": "Reporting service" };
const THINGS = { "cfg-portal": "Portal settings", "doc-clients": "Client list", "doc-contracts": "Contracts", "doc-handbook": "Handbook", "doc-invoices": "Invoices", "doc-payroll": "Payroll", "web-checkout": "Payment page" };
const options = (from: Record<string, string>) => Object.entries(from).map(([id, name]) => <option key={id} value={id}>{name} ({id})</option>);
function Simulator({ data }: { data: Data }) {
  const [type, setType] = useState("LAB_SUSPEND_TEST_ACCOUNT"), [target, setTarget] = useState("acct-mara"), [param, setParam] = useState(""), [incident, setIncident] = useState(""), [out, setOut] = useState<Decision>();
  const list = useQuery({ queryKey: ["incidents", "graph"], queryFn: () => api<Paged<IncidentRow>>("/incidents?size=50") });
  const act = useAct(), spec = data.catalog.find((s) => s.action_type === type), key = spec?.params[0];
  return <section className="card stack"><h2>Policy simulator</h2><p className="muted">See what the gateway would decide. Nothing is saved or run.</p>
    <form className="stack" onSubmit={(e) => { e.preventDefault(); act.mutate(async () => setOut(await post<Decision>("/policies/simulate", { proposal: { action_type: type, target, params: key && param ? { [key]: param } : {} }, incident_id: incident || null }))); }}>
      <div className="grid" style={{ gap: 14 }}><label className="field c6 half"><span>Action</span><select className="input" value={type} onChange={(e) => { setType(e.target.value); setParam(""); }}>{data.catalog.map((s) => <option key={s.action_type} value={s.action_type}>{s.title}</option>)}<option value="RUN_SHELL">Run a shell command (not in catalog)</option></select></label>
        <label className="field c6 half"><span>Target</span><select className="input" value={target} onChange={(e) => setTarget(e.target.value)}><optgroup label="People">{options(PEOPLE)}</optgroup><optgroup label="Files">{options(THINGS)}</optgroup><optgroup label="Not registered"><option>production-server</option></optgroup></select></label>
        {key && <label className="field c6 half"><span>{sentence(key)}</span><select className="input" value={param} onChange={(e) => setParam(e.target.value)}><option value="">Not provided</option>{key === "baseline_id" ? Object.keys(THINGS).map((t) => <option key={t}>{`base-${t}-v1`}</option>) : options(PEOPLE)}</select></label>}
        <label className="field c6 half"><span>Incident that would justify it</span><select className="input" value={incident} onChange={(e) => setIncident(e.target.value)}><option value="">None</option>{list.data?.items.map((i) => <option key={i.id} value={i.id}>{i.ref} {i.title}</option>)}</select></label></div>
      <div><button className="btn primary" disabled={act.isPending}>Simulate</button></div></form>
    {out && <div className="stack s" role="status"><Notice tone={out.effect === "deny" ? "bad" : out.effect === "review" ? "warn" : "good"}><b>{out.effect === "deny" ? "Deny" : out.effect === "review" ? "Needs approval" : "Allow"}: {out.code}</b><br />{out.reason}</Notice><Checks items={out.trace.map((t) => ({ name: sentence(t.rule), passed: t.passed, expected: "pass", observed: t.detail }))} /></div>}</section>;
}

function Editor({ data }: { data: Data }) {
  const lab = useLab(), admin = useCan("admin"), [draft, setDraft] = useState<PolicySettings>(data.active.settings), [saving, setSaving] = useState(false), act = useAct("Policy saved. Plans made under the old version can no longer run.");
  const version = data.active.version;
  useEffect(() => setDraft(data.active.settings), [version]); // eslint-disable-line react-hooks/exhaustive-deps -- reset only when a new version lands
  const flip = (key: "enabled_actions" | "protected_targets", v: string) => setDraft((d) => ({ ...d, [key]: d[key].includes(v) ? d[key].filter((x) => x !== v) : [...d[key], v].sort() }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(data.active.settings);
  return <section className="card stack"><div className="row between"><h2>Active policy</h2><Chip tone="info">Version {version}</Chip></div>{!admin && <p className="small muted">Only an administrator can change this.</p>}
    <fieldset disabled={!admin} style={{ border: 0, padding: 0, margin: 0 }} className="stack"><div className="stack s"><h3>Enabled actions</h3>{data.catalog.map((s) => <label key={s.action_type} className="check"><input type="checkbox" checked={draft.enabled_actions.includes(s.action_type)} onChange={() => flip("enabled_actions", s.action_type)} /><span>{s.title}</span></label>)}</div>
      <div className="stack s"><h3>Needs two different people</h3><p className="small muted">For actions you never want one person to run alone.</p>{data.catalog.map((s) => <label key={s.action_type} className="check"><input type="checkbox" checked={(draft.two_person_actions ?? []).includes(s.action_type)} onChange={() => setDraft((d) => { const now = d.two_person_actions ?? []; return { ...d, two_person_actions: now.includes(s.action_type) ? now.filter((x) => x !== s.action_type) : [...now, s.action_type].sort() }; })} /><span>{s.title}</span></label>)}</div>
      {lab ? <><div className="stack s"><h3>Protected from every change</h3><p className="small muted">No repair may touch these, not even an approved one.</p>{Object.entries({ ...PEOPLE, ...THINGS }).map(([t, name]) => <label key={t} className="check"><input type="checkbox" checked={draft.protected_targets.includes(t)} onChange={() => flip("protected_targets", t)} /><span>{name} <span className="small mono muted">{t}</span></span></label>)}</div>
      <label className="check"><input type="checkbox" checked={draft.demo_auto_approve} onChange={() => setDraft({ ...draft, demo_auto_approve: !draft.demo_auto_approve })} /><span>Demo mode: pre-approve in-scope, reversible lab actions<br /><span className="small muted">They still need every other gate, and someone still has to run them.</span></span></label></> : <p className="muted">A real computer always waits for a person. Automatic approval does not exist here.</p>}</fieldset>
    {admin && <div className="row"><button className="btn primary" disabled={!dirty} onClick={() => setSaving(true)}>Save new version</button>{dirty && <button className="btn ghost" onClick={() => setDraft(data.active.settings)}>Discard changes</button>}</div>}
    {saving && <ReasonModal title={`Save policy version ${version + 1}`} confirm="Save policy" busy={act.isPending} onClose={() => setSaving(false)} onSubmit={(reason) => act.mutate(() => post("/policies", { settings: draft, reason }), { onSettled: () => setSaving(false) })}><p>Open plans were made under version {version} and will stop working.</p></ReasonModal>}</section>;
}

export function Policies() {
  const lab = useLab(), q = useQuery({ queryKey: ["policies"], queryFn: () => api<Data>("/policies") });
  return <><PageHead title="Policies">Anything not listed is denied. The gateway is ordinary code and never reads what a model wrote.</PageHead><Load q={q} height={520}>{(d) => <div className="grid"><div className="stack c7">{lab && <Simulator data={d} />}
    <section className="card flush"><div className="cardhead"><h2>What each role can do</h2></div><div className="tablewrap"><table className="stackable"><thead><tr><th>Component</th><th>Can</th><th>Cannot</th></tr></thead><tbody>{d.agents.map((a) => <tr key={a.name}><td><span className="title">{a.name}</span><div className="small faint">{sentence(a.kind)}</div></td><td data-l="Can">{a.can.join(". ")}</td><td className="muted" data-l="Cannot">{a.cannot.join(". ")}</td></tr>)}</tbody></table></div></section>
    <section className="card flush"><div className="cardhead"><h2>Recent decisions</h2></div>{d.decisions.length ? <div className="tablewrap"><table className="stackable"><thead><tr><th>Time</th><th>Proposal</th><th>Decision</th><th>Reason</th></tr></thead><tbody>{d.decisions.slice(0, 12).map((x) => <tr key={x.id}><td className="nowrap">{dateTime(x.created_at)}</td><td className="break"><span>{d.catalog.find((s) => s.action_type === x.proposal.action_type)?.title ?? x.proposal.action_type}</span><div className="small faint">{x.proposal.target}, by {x.proposed_by}</div></td><td data-l="Decision"><Chip tone={x.effect === "deny" ? "bad" : x.effect === "review" ? "warn" : "good"}>{sentence(x.effect)}</Chip></td><td className="muted">{x.reason}</td></tr>)}</tbody></table></div> : <Empty title="No decisions yet" />}</section></div>
    <div className="stack c5"><Editor data={d} /><section className="card stack"><h2>Version history</h2><ul className="stack s">{d.history.map((h) => <li key={h.id}><b style={{ fontWeight: 500 }}>Version {h.version}</b>{h.active && ", active"}<div className="small muted">{h.reason}. {h.changed_by}, {dateTime(h.created_at)}</div></li>)}</ul></section></div></div>}</Load></>;
}
