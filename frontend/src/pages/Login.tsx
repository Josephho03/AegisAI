import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, post } from "../api/client";
import { Notice } from "../components/ui";

/** Original motif: concentric survey rings with one bearing resolved. */
function Motif() {
  return <svg className="motif" viewBox="0 0 700 900" preserveAspectRatio="xMidYMid slice" aria-hidden fill="none">
    {[90, 160, 240, 330, 430, 540].map((r, i) => <circle key={r} cx="430" cy="430" r={r} stroke="#29394c" strokeWidth="1" strokeDasharray={i % 2 ? "2 9" : undefined} />)}
    {Array.from({ length: 48 }, (_, i) => { const a = (i * Math.PI) / 24, long = i % 4 === 0; return <line key={i} x1={430 + Math.cos(a) * 330} y1={430 + Math.sin(a) * 330} x2={430 + Math.cos(a) * (long ? 350 : 339)} y2={430 + Math.sin(a) * (long ? 350 : 339)} stroke="#3c516a" />; })}
    <path d="M430 430 716 265" stroke="#39d8c2" strokeWidth="1.5" /><path d="M430 190a240 240 0 0 1 208 120" stroke="#39d8c2" strokeWidth="2" /><path d="m430 372 12 46-12 74-12-74z" fill="#39d8c2" /><circle cx="638" cy="310" r="5" fill="#0f1621" stroke="#39d8c2" strokeWidth="2" /></svg>;
}

export function Login() {
  const go = useNavigate(), client = useQueryClient();
  const info = useQuery({ queryKey: ["public"], queryFn: () => api<{ demo_mode: boolean; demo_accounts: string[] }>("/public") });
  const [email, setEmail] = useState(""), [password, setPassword] = useState("");
  const signIn = useMutation({ mutationFn: () => post("/auth/login", { email, password }), onSuccess: async () => { await client.resetQueries({ queryKey: ["me"] }); go("/overview"); } });
  return <main className="login"><div className="art"><Motif /><div className="brand"><img src="/emblem.svg" alt="" /><span>AegisAI</span></div>
    <div><h1>Recovery you can check.</h1><p className="muted" style={{ maxWidth: "44ch" }}>AI helps explain an incident. Code decides what may run. A separate check proves the fix worked.</p></div></div>
    <div className="formside"><form onSubmit={(e) => { e.preventDefault(); signIn.mutate(); }}><h1 style={{ fontSize: 24 }}>Sign in</h1>
      <label className="field"><span>Email</span><input className="input" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      <label className="field"><span>Password</span><input className="input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {signIn.error && <Notice tone="bad">{signIn.error.message}</Notice>}
      <button className="btn primary" disabled={signIn.isPending}>{signIn.isPending ? "Signing in…" : "Sign in"}</button>
      {info.data?.demo_mode && <div className="stack s"><p className="small muted">Local demo accounts. The password is AEGIS_DEMO_PASSWORD in your .env file.</p><div className="row tight">{info.data.demo_accounts.map((a) => <button type="button" key={a} className="btn sm" onClick={() => setEmail(a)}>{a.split("@")[0]}</button>)}</div></div>}
    </form></div></main>;
}
