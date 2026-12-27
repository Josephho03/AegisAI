import { useMutation, useQuery } from "@tanstack/react-query";
import { api, post } from "../api/client";
import type { Status } from "../api/types";
import { useGuide, useMe } from "../app/session";
import { Chip, Load, Notice, PageHead } from "../components/ui";
import { Play } from "lucide-react";
import { useState } from "react";
import { sentence } from "../utils/format";

type Drift = { status: string; samples?: number; needed?: number; reason?: string; features?: { feature: string; label: string; psi: number }[] };
const DRIFT: Record<string, string> = { stable: "Recent activity looks like the training data.", watch: "Small shift from the training data.", shifted: "Recent activity differs from the training data. Expect more false alarms or misses until the model is retrained.", insufficient: "Not enough recent activity to compare.", unavailable: "No trained model." };

function Password() {
  const [current, setCurrent] = useState(""), [next, setNext] = useState("");
  const save = useMutation({ mutationFn: () => post("/me/password", { current, new: next }), onSuccess: () => { setCurrent(""); setNext(""); } });
  return <section className="card c5"><form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}><h2>Change your password</h2><label className="field"><span>Current password</span><input className="input" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></label><label className="field"><span>New password, 12 characters or more</span><input className="input" type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} /></label>{save.error && <Notice tone="bad">{save.error.message}</Notice>}{save.isSuccess && <Notice tone="good">Saved. Your other sessions were signed out.</Notice>}<div><button className="btn" disabled={save.isPending}>Save password</button></div></form></section>;
}

export function SettingsPage() {
  const me = useMe(), guide = useGuide(), q = useQuery({ queryKey: ["status"], queryFn: () => api<Status>("/settings/status"), refetchInterval: 15_000 }), drift = useQuery({ queryKey: ["drift"], queryFn: () => api<Drift>("/drift") });
  return <><PageHead title="Settings">Service health and configuration. Secrets live in the server environment and are never shown here.</PageHead><Load q={q} height={420}>{(s) => <div className="grid">
    <section className="card c7 stack"><h2>Interactive guide</h2><p className="muted">Work through one practice incident, then take a short tour of the screen. It opened when you first signed in, and you can play it as often as you like.</p><div><button className="btn primary" onClick={guide}><Play size={15} aria-hidden />Play the guide</button></div></section>
    <Password />
    <section className="card c7 stack"><h2>Services</h2><ul className="stack">{([["Database", s.database], ["Lab", s.lab], ["Job queue", s.queue], ["Anomaly model", s.anomaly_model]] as const).map(([name, v]) => <li key={name} className="row between"><span>{name}<br /><span className="small muted">{v.detail}</span></span><Chip tone={v.ok ? "good" : "bad"}>{v.ok ? "Working" : "Needs attention"}</Chip></li>)}</ul></section>
    <section className="card c5 stack"><div className="row between"><h2>AI provider</h2><Chip tone={s.ai.available ? "good" : "warn"}>{s.ai.available ? "Available" : "Offline mode"}</Chip></div><p className="muted">{s.ai.detail}</p><dl className="meta"><dt>Provider</dt><dd>{sentence(s.ai.provider)}</dd><dt>Model</dt><dd className="mono">{s.ai.model}</dd></dl><p className="muted">{s.live_ai ? "It may also read data from My systems." : "It does not receive data from My systems."}</p><p className="small muted">Set AEGIS_AI_PROVIDER in .env to ollama for a local model, or to anthropic with AEGIS_AI_ALLOW_EXTERNAL=true. Then restart.</p></section>
    <section className="card c7 stack"><div className="row between"><h2>Model drift</h2>{drift.data && <Chip tone={drift.data.status === "stable" ? "good" : drift.data.status === "shifted" ? "bad" : "warn"}>{sentence(drift.data.status)}</Chip>}</div><Load q={drift} height={120}>{(d) => <><p className="muted">{DRIFT[d.status]} {d.samples !== undefined && `${d.samples} windows from the last 7 days.`}</p>{d.features && <table><thead><tr><th style={{ paddingLeft: 0 }}>Feature</th><th className="num">Stability index</th></tr></thead><tbody>{d.features.slice(0, 5).map((f) => <tr key={f.feature}><td style={{ paddingLeft: 0 }}>{sentence(f.label)}</td><td className="num">{f.psi.toFixed(3)}</td></tr>)}</tbody></table>}<p className="small faint">Above 0.10 is worth watching. Above 0.25 is a clear shift.</p></>}</Load></section>
    <div className="stack c5"><section className="card stack"><h2>What this API process may do in the lab</h2><ul className="stack s">{Object.entries(s.capabilities).map(([k, v]) => <li key={k} className="row between"><span>{sentence(k)}</span><Chip tone={v ? "info" : ""}>{v ? "Holds token" : "No token"}</Chip></li>)}</ul><p className="small muted">In the Docker setup only the worker can execute actions.</p></section>
      <section className="card stack"><h2>You</h2><dl className="meta"><dt>Signed in as</dt><dd>{me.email}</dd><dt>Role</dt><dd>{sentence(me.role)}</dd><dt>Can</dt><dd>{me.permissions.join(", ")}</dd><dt>Plan lifetime</dt><dd>{s.limits.plan_ttl_minutes} minutes</dd></dl></section></div></div>}</Load></>;
}
