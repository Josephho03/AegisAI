import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, post } from "../api/client";
import { useMe } from "../app/session";
import { age, dateTime } from "../utils/format";
import { useAct } from "./ActionCard";
import { Chip, Load, Modal, Notice } from "./ui";

/** Drawn from rows of 0 and 1, so the secret key never leaves this page for an image service. */
export function Qr({ rows }: { rows: string[] }) {
  const n = rows.length, path = rows.flatMap((r, y) => [...r].map((v, x) => (v === "1" ? `M${x} ${y}h1v1h-1z` : ""))).join("");
  return <svg className="qr" viewBox={`-3 -3 ${n + 6} ${n + 6}`} role="img" aria-label="QR code for an authenticator app" shapeRendering="crispEdges"><rect x={-3} y={-3} width={n + 6} height={n + 6} fill="#fff" /><path d={path} fill="#000" /></svg>;
}

function TurnOn({ onClose }: { onClose: () => void }) {
  const client = useQueryClient(), [code, setCode] = useState(""), made = useQuery({ queryKey: ["me", "second-factor"], queryFn: () => post<{ key: string; qr: string[] }>("/me/second-factor"), staleTime: Infinity, gcTime: 0, refetchOnWindowFocus: false });
  const confirm = useMutation({ mutationFn: () => post<{ recovery_codes: string[] }>("/me/second-factor/confirm", { code }), onSuccess: () => client.invalidateQueries({ queryKey: ["me"], exact: true }) });
  return <Modal title={confirm.data ? "Save your recovery codes" : "Turn on two-step sign-in"} onClose={onClose}>{confirm.data ? <><Notice tone="good">Two-step sign-in is on.</Notice><p>If you lose your phone, each of these codes lets you in once. They are shown only now, so keep them somewhere safe.</p><ul className="codes mono">{confirm.data.recovery_codes.map((c) => <li key={c}>{c}</li>)}</ul><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" onClick={onClose}>I saved them</button></div></> : <Load q={made} height={260}>{(d) => <form className="stack" style={{ padding: 0 }} onSubmit={(e) => { e.preventDefault(); confirm.mutate(); }}><div className="row start" style={{ gap: 20 }}><Qr rows={d.qr} /><div className="stack s" style={{ flex: "1 1 200px" }}><p>Scan this with an authenticator app such as Google Authenticator, Microsoft Authenticator or 1Password.</p><details><summary>Type a key instead</summary><p className="mono break" style={{ marginTop: 8 }}>{d.key}</p></details></div></div><label className="field"><span>The 6-digit code it shows</span><input className="input mono" autoFocus inputMode="numeric" autoComplete="one-time-code" required pattern="[0-9 ]{6,7}" maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} /></label>{confirm.error && <Notice tone="bad">{confirm.error.message}</Notice>}<div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" disabled={confirm.isPending || code.replace(/\s/g, "").length < 6}>Turn it on</button></div></form>}</Load>}</Modal>;
}

type Session = { id: string; client: string; created_at: string; last_used_at: string; current: boolean };
export function Security() {
  const me = useMe(), client = useQueryClient(), [open, setOpen] = useState<"" | "on" | "off">(""), [password, setPassword] = useState(""), act = useAct("Signed out everywhere else.");
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api<{ items: Session[] }>("/me/sessions") });
  const off = useMutation({ mutationFn: () => post("/me/second-factor/off", { password }), onSuccess: async () => { setOpen(""); setPassword(""); await client.invalidateQueries({ queryKey: ["me"] }); } });
  return <section className="card stack" aria-labelledby="signin"><div className="row between"><h2 id="signin">Two-step sign-in</h2><Chip tone={me.second_factor ? "good" : "warn"}>{me.second_factor ? "On" : "Off"}</Chip></div><p className="muted">{me.second_factor ? "Signing in needs your password and a code from your phone." : "With this on, a stolen password is not enough. You also need a code from an app on your phone."}</p><div>{me.second_factor ? <button className="btn" onClick={() => setOpen("off")}>Turn it off</button> : <button className="btn primary" onClick={() => setOpen("on")}>Turn it on</button>}</div>
    <h3 style={{ marginTop: 8 }}>Where you are signed in</h3><Load q={sessions} height={90}>{(d) => <><ul className="stack s">{d.items.slice(0, 6).map((s) => <li key={s.id} className="row between"><span>{s.client}<br /><span className="small faint">Since {dateTime(s.created_at)}</span></span>{s.current ? <Chip tone="good">This one</Chip> : <span className="small muted">Used {age(s.last_used_at)} ago</span>}</li>)}</ul>{d.items.length > 6 && <p className="small muted">And {d.items.length - 6} more.</p>}{d.items.length > 1 && <div><button className="btn sm" disabled={act.isPending} onClick={() => act.mutate(() => post("/me/sessions/end-others"))}>Sign out everywhere else</button></div>}</>}</Load>
    {open === "on" && <TurnOn onClose={() => setOpen("")} />}
    {open === "off" && <Modal title="Turn off two-step sign-in" onClose={() => setOpen("")}><form className="stack" style={{ padding: 0 }} onSubmit={(e) => { e.preventDefault(); off.mutate(); }}><p>After this, your password alone opens the account.</p><label className="field"><span>Your password</span><input className="input" type="password" autoFocus autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>{off.error && <Notice tone="bad">{off.error.message}</Notice>}<div className="row" style={{ justifyContent: "flex-end" }}><button className="btn danger" disabled={off.isPending || !password}>Turn it off</button></div></form></Modal>}</section>;
}

export function PasswordForm({ first }: { first?: boolean }) {
  const [current, setCurrent] = useState(""), [next, setNext] = useState(""), client = useQueryClient();
  const save = useMutation({ mutationFn: () => post("/me/password", { current, new: next }), onSuccess: async () => { setCurrent(""); setNext(""); await client.invalidateQueries({ queryKey: ["me"] }); } });
  return <form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>{first ? <><h1>Choose your password</h1><p className="muted">An administrator gave you a temporary password. Replace it with one that only you know.</p></> : <h2>Change your password</h2>}<label className="field"><span>{first ? "Temporary password" : "Current password"}</span><input className="input" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></label><label className="field"><span>New password, 12 characters or more</span><input className="input" type="password" autoComplete="new-password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} /></label>{save.error && <Notice tone="bad">{save.error.message}</Notice>}{save.isSuccess && !first && <Notice tone="good">Saved. Your other sessions were signed out.</Notice>}<div><button className={`btn ${first ? "primary" : ""}`} disabled={save.isPending}>Save password</button></div></form>;
}
