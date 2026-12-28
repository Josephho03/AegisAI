import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError, post } from "../api/client";
import { asset } from "../app/demo";
import { still } from "../components/motion";
import { Notice } from "../components/ui";
import { Scene, type NodeId } from "../range/engine";

/** Decoration only: an invented loop of attempts, refusals and ordinary work. Nothing here is data. */
function Scenery() {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const node = ref.current!, g = node.getContext("2d"), box = node.parentElement!;
    if (!g) return;
    const scene = new Scene(), ids: NodeId[] = ["identity", "portal", "documents", "helpdesk"];
    scene.still = still();
    let frame = 0, last = performance.now(), n = 0;
    const size = new ResizeObserver(() => { const r = box.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); node.width = r.width * d; node.height = r.height * d; scene.view = { w: r.width, h: r.height, left: 0, right: 0, top: 20, bottom: r.height * 0.3 }; g.setTransform(d, 0, 0, d, 0, 0); if (scene.still) { scene.step(0.05); scene.draw(g); } });
    const paint = (now: number) => { if (!document.hidden) { scene.step(Math.min(0.05, (now - last) / 1000)); scene.draw(g); } last = now; frame = requestAnimationFrame(paint); };
    const beat = scene.still ? undefined : setInterval(() => {
      const to = ids[n % 4]!; n++;
      scene.event(to, n % 3 !== 0, true); scene.attack(n % 14 < 9);
      if (n % 14 === 9) scene.scan();
      if (n % 14 === 11) { scene.prove(to); scene.look(to, "safe"); setTimeout(() => scene.look(to, "calm"), 3200); }
    }, 420);
    size.observe(box);
    if (!scene.still) frame = requestAnimationFrame(paint);
    return () => { cancelAnimationFrame(frame); clearInterval(beat); size.disconnect(); };
  }, []);
  return <canvas ref={ref} className="scenery" aria-hidden />;
}

export function Login() {
  const go = useNavigate(), client = useQueryClient();
  const info = useQuery({ queryKey: ["public"], queryFn: () => api<{ demo_mode: boolean; demo_accounts: string[] }>("/public") });
  const [email, setEmail] = useState(""), [password, setPassword] = useState(""), [code, setCode] = useState("");
  const signIn = useMutation({ mutationFn: () => post("/auth/login", { email, password, ...(code ? { code } : {}) }), onSuccess: async () => { await client.resetQueries({ queryKey: ["me"] }); go("/overview"); } });
  const step = signIn.error instanceof ApiError && ["second_factor_required", "second_factor_wrong"].includes(signIn.error.code) || !!code;
  return <main className="login"><div className="art"><Scenery /><div className="brand"><img src={asset("emblem.svg")} alt="" /><span>AegisAI</span></div>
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
