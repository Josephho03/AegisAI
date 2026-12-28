import { useQuery } from "@tanstack/react-query";
import { api, finished, post } from "../api/client";
import type { Status } from "../api/types";
import { asset, DEMO } from "../app/demo";
import { useCan, useGuide, useMe } from "../app/session";
import { useAct } from "../components/ActionCard";
import { PasswordForm, Security } from "../components/Security";
import { Chip, Load, PageHead } from "../components/ui";
import { BookOpen, Play } from "lucide-react";
import { sentence } from "../utils/format";

type Drift = { status: string; samples?: number; needed?: number; reason?: string; features?: { feature: string; label: string; psi: number }[] };
const DRIFT: Record<string, string> = { stable: "Recent activity looks like the training data.", watch: "Small shift from the training data.", shifted: "Recent activity differs from the training data. Expect more false alarms or misses until the model is retrained.", insufficient: "Not enough recent activity to compare.", unavailable: "No trained model." };

export function SettingsPage() {
  const me = useMe(), admin = useCan("admin"), test = useAct("Your channel accepted the test alert. Have a look."), guide = useGuide(), q = useQuery({ queryKey: ["status"], queryFn: () => api<Status>("/settings/status"), refetchInterval: 15_000 }), drift = useQuery({ queryKey: ["drift"], queryFn: () => api<Drift>("/drift") });
  return <><PageHead title="Settings">Service health and configuration. Secrets live in the server environment and are never shown here.</PageHead><Load q={q} height={420}>{(s) => <div className="grid">
    <div className="stack l c7">
    <section className="card stack"><h2>Learn AegisAI</h2><p className="muted">Work through one practice incident, then take a short tour of the screen. It opened when you first signed in, and you can play it as often as you like.</p><div><button className="btn primary" onClick={guide}><Play size={15} aria-hidden />Play the guide</button></div>
      <p className="muted">The user manual explains every page in plain words, and how to protect your own computer step by step.</p><div><a className="btn" href={asset("AegisAI-User-Manual.pdf")} target="_blank" rel="noreferrer"><BookOpen size={15} aria-hidden />Open the user manual</a></div></section>
    {!DEMO && <Security />}
    <section className="card stack"><h2>Services</h2><ul className="stack">{([["Database", s.database], ["Lab", s.lab], ["Job queue", s.queue], ["Anomaly model", s.anomaly_model]] as const).map(([name, v]) => <li key={name} className="row between"><span>{name}<br /><span className="small muted">{v.detail}</span></span><Chip tone={v.ok ? "good" : "bad"}>{v.ok ? "Working" : "Needs attention"}</Chip></li>)}</ul></section>
    <section className="card stack"><div className="row between"><h2>Model drift</h2>{drift.data && <Chip tone={drift.data.status === "stable" ? "good" : drift.data.status === "shifted" ? "bad" : "warn"}>{sentence(drift.data.status)}</Chip>}</div><Load q={drift} height={120}>{(d) => <><p className="muted">{DRIFT[d.status]} {d.samples !== undefined && `${d.samples} windows from the last 7 days.`}</p>{d.features && <table><thead><tr><th style={{ paddingLeft: 0 }}>Feature</th><th className="num">Stability index</th></tr></thead><tbody>{d.features.slice(0, 5).map((f) => <tr key={f.feature}><td style={{ paddingLeft: 0 }}>{sentence(f.label)}</td><td className="num">{f.psi.toFixed(3)}</td></tr>)}</tbody></table>}<p className="small faint">Above 0.10 is worth watching. Above 0.25 is a clear shift.</p></>}</Load></section></div>
    <div className="stack l c5">
    {!DEMO && <section className="card"><PasswordForm /></section>}
    <section className="card stack"><div className="row between"><h2>Alerts</h2><Chip tone={s.alerts.on ? "good" : "warn"}>{s.alerts.on ? "On" : "Off"}</Chip></div><p className="muted break">{s.alerts.detail}</p><p className="small muted">An alert names the incident and links to it. It never contains evidence, file contents or passwords.</p>{admin && s.alerts.on && <div><button className="btn sm" disabled={test.isPending} onClick={() => test.mutate(async () => finished((await post<{ job_id: string }>("/settings/alerts/test")).job_id, "The test alert"))}>{test.isPending ? "Sending…" : "Send a test alert"}</button></div>}</section>
    <section className="card stack"><div className="row between"><h2>AI provider</h2><Chip tone={s.ai.available ? "good" : "warn"}>{s.ai.available ? "Available" : "Offline mode"}</Chip></div><p className="muted">{s.ai.detail}</p><dl className="meta"><dt>Provider</dt><dd>{sentence(s.ai.provider)}</dd><dt>Model</dt><dd className="mono">{s.ai.model}</dd></dl><p className="muted">{s.live_ai ? "It may also read data from My systems." : "It does not receive data from My systems."}</p><p className="small muted">For a free model on your own computer, install Ollama and run <span className="mono">python scripts/connect_ai.py</span>. The README explains the Claude API option.</p></section>
    <section className="card stack"><h2>What this API process may do in the lab</h2><ul className="stack s">{Object.entries(s.capabilities).map(([k, v]) => <li key={k} className="row between"><span>{sentence(k)}</span><Chip tone={v ? "info" : ""}>{v ? "Holds token" : "No token"}</Chip></li>)}</ul><p className="small muted">In the Docker setup only the worker can execute actions.</p></section>
      <section className="card stack"><h2>You</h2><dl className="meta"><dt>Signed in as</dt><dd>{me.email}</dd><dt>Role</dt><dd>{sentence(me.role)}</dd><dt>Can</dt><dd>{me.permissions.join(", ")}</dd><dt>Plan lifetime</dt><dd>{s.limits.plan_ttl_minutes} minutes</dd></dl></section></div></div>}</Load></>;
}
