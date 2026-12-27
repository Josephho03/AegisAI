import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError, post } from "../api/client";
import { Dial } from "../components/Dial";
import { Notice } from "../components/ui";

export function Login() {
  const go = useNavigate(), client = useQueryClient();
  const info = useQuery({ queryKey: ["public"], queryFn: () => api<{ demo_mode: boolean; demo_accounts: string[] }>("/public") });
  const [email, setEmail] = useState(""), [password, setPassword] = useState(""), [code, setCode] = useState("");
  const signIn = useMutation({ mutationFn: () => post("/auth/login", { email, password, ...(code ? { code } : {}) }), onSuccess: async () => { await client.resetQueries({ queryKey: ["me"] }); go("/overview"); } });
  const step = signIn.error instanceof ApiError && ["second_factor_required", "second_factor_wrong"].includes(signIn.error.code) || !!code;
  return <main className="login"><div className="art"><Dial /><div className="brand"><img src="/emblem.svg" alt="" /><span>AegisAI</span></div>
    <div><h1>Recovery you can check.</h1><p className="muted" style={{ maxWidth: "36ch" }}>AI helps explain an incident. Code decides what may run. A separate check proves the fix worked.</p></div></div>
    <div className="formside"><form onSubmit={(e) => { e.preventDefault(); signIn.mutate(); }}><h1>Sign in</h1>
      <label className="field"><span>Email</span><input className="input" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      <label className="field"><span>Password</span><input className="input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {step && <label className="field"><span>Code from your authenticator app, or a recovery code</span><input className="input mono" autoFocus autoComplete="one-time-code" required maxLength={20} value={code} onChange={(e) => setCode(e.target.value)} /></label>}
      {signIn.error && !(signIn.error instanceof ApiError && signIn.error.code === "second_factor_required") && <Notice tone="bad">{signIn.error.message}</Notice>}
      <button className="btn primary" disabled={signIn.isPending}>{signIn.isPending ? "Signing in…" : "Sign in"}</button>
      {info.data?.demo_mode && <div className="stack s"><p className="small muted">Local demo accounts. The password is AEGIS_DEMO_PASSWORD in your .env file.</p><div className="row tight">{info.data.demo_accounts.map((a) => <button type="button" key={a} className="btn sm" onClick={() => setEmail(a)}>{a.split("@")[0]}</button>)}</div></div>}
    </form></div></main>;
}
