import { useMutation, useQuery } from "@tanstack/react-query";
import { Copy, Send } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, post } from "../api/client";
import type { IncidentRow, Paged, Status } from "../api/types";
import { DEMO } from "../app/demo";
import { Chip, Notice, PageHead, Thinking, useToast } from "../components/ui";
import { dateTime, plural } from "../utils/format";

type Reply = { answer: string; citations: { id: string; kind: string; label: string }[]; limitations: string; provider: string; model: string; fallback: boolean; error: string; dropped_citations: number; at: string };
type Turn = { id: number; question: string; incident: string; reply?: Reply; error?: string };
const PROMPTS = ["What needs attention right now?", "Explain this incident", "What evidence supports the recommendation?", "How can recovery be verified?", "Who can approve an action?"];

/** Bold, lists and paragraphs only. Text becomes React nodes, so markup in an answer stays text. */
export function Prose({ text }: { text: string }) {
  const inline = (line: string): ReactNode[] => line.split(/(\*\*[^*]+\*\*)/).map((s, i) => (s.startsWith("**") && s.endsWith("**") ? <b key={i}>{s.slice(2, -2)}</b> : s));
  const out: ReactNode[] = [];
  let list: string[] = [];
  const flush = () => { if (list.length) { const items = list; out.push(<ul key={`l${out.length}`}>{items.map((l, i) => <li key={i}>{inline(l)}</li>)}</ul>); list = []; } };
  for (const line of text.split("\n")) {
    if (/^\s*[-*] /.test(line)) { list.push(line.replace(/^\s*[-*] /, "")); continue; }
    flush();
    if (line.trim()) out.push(<p key={out.length}>{inline(line.replace(/^#+ /, ""))}</p>);
  }
  flush();
  return <div className="prose">{out}</div>;
}

export function Analyst() {
  const [p, setP] = useSearchParams(), incident = p.get("incident") ?? "", [text, setText] = useState(""), [turns, setTurns] = useState<Turn[]>([]);
  const next = useRef(0), toast = useToast();
  const list = useQuery({ queryKey: ["incidents", "graph"], queryFn: () => api<Paged<IncidentRow>>("/incidents?size=50") });
  const status = useQuery({ queryKey: ["status"], queryFn: () => api<Status>("/settings/status") });
  const ask = useMutation({
    mutationFn: ({ question, scope }: { id: number; question: string; scope: string }) => post<Reply>("/analyst/query", { question, incident_id: scope || null }),
    onSuccess: (reply, v) => setTurns((t) => t.map((x) => (x.id === v.id ? { ...x, reply } : x))), onError: (e, v) => setTurns((t) => t.map((x) => (x.id === v.id ? { ...x, error: e.message } : x))),
  });
  const send = (question: string) => { if (question.trim().length < 3 || ask.isPending) return; const id = ++next.current; setTurns((t) => [...t, { id, question, incident }]); setText(""); ask.mutate({ id, question, scope: incident }); };
  const link = (c: Reply["citations"][number], scope: string) => c.kind === "runbook" ? `/playbooks#${c.id.split("@")[0]}` : c.kind === "incident" ? `/incidents/${c.id}` : `/incidents/${scope}?tab=evidence&event=${c.id}`;
  const about = (s: string) => /this incident|recommendation/.test(s) || (DEMO && /recovery/.test(s));
  const asks = PROMPTS.filter((s) => !DEMO || !incident || about(s)).map((s) => <button key={s} className="btn" disabled={ask.isPending || (!incident && about(s))} title={!incident && about(s) ? "Choose an incident first" : undefined} onClick={() => send(s)}>{s}</button>);
  return <><PageHead title="AI analyst">Ask about stored evidence and approved runbooks. The analyst can read, but it cannot run or approve anything.</PageHead>
    <div className="chat"><section className="card flush"><div className="msgs" aria-live="polite">{turns.length === 0 && <div className="stack"><h2>Start with a question</h2><div className="row">{asks}</div></div>}
      {turns.map((t) => <div key={t.id} style={{ display: "contents" }}><div className="msg me">{t.question}</div><div className="msg stack s">{t.error ? <Notice tone="bad">{t.error} <button className="btn sm" onClick={() => { setTurns((all) => all.filter((x) => x.id !== t.id)); send(t.question); }}>Ask again</button></Notice> : !t.reply ? <Thinking label="Reading evidence…" /> : <>
        <Prose text={t.reply.answer} />{t.reply.citations.length > 0 && <div className="row tight" aria-label="Sources">{t.reply.citations.map((c, n) => <Link key={c.id} className="cite" style={{ fontFamily: "var(--sans)" }} to={link(c, t.incident)} title={c.id}>[{n + 1}] {c.label}</Link>)}</div>}
        <p className="small muted">{t.reply.limitations}{t.reply.error && ` The model failed: ${t.reply.error}.`}{t.reply.dropped_citations > 0 && ` ${plural(t.reply.dropped_citations, "unknown citation")} removed.`}</p>
        <div className="row small faint"><span>{t.reply.fallback ? "Offline retrieval" : `${t.reply.provider}: ${t.reply.model}`}, {dateTime(t.reply.at)}</span><button className="btn ghost sm" onClick={() => void navigator.clipboard.writeText(t.reply!.answer).then(() => toast("Answer copied."), () => toast("The browser blocked copying.", true))}><Copy size={14} aria-hidden />Copy</button></div></>}</div></div>)}</div>
      {DEMO && turns.length > 0 && <div className="row" style={{ padding: "0 24px 22px" }} role="group" aria-label="Questions">{asks}</div>}
      {!DEMO && <form className="ask" onSubmit={(e) => { e.preventDefault(); send(text); }}><input className="input" aria-label="Your question" placeholder="Ask about evidence, a runbook or recovery" value={text} maxLength={1000} onChange={(e) => setText(e.target.value)} /><button className="btn primary" disabled={text.trim().length < 3 || ask.isPending}><Send size={15} aria-hidden />Ask</button></form>}</section>
      <aside className="stack"><section className="card stack"><label className="field"><span>Evidence scope</span><select className="input" value={incident} onChange={(e) => setP(e.target.value ? { incident: e.target.value } : {})}><option value="">All recent incidents</option>{list.data?.items.map((i) => <option key={i.id} value={i.id}>{i.ref} {i.title}</option>)}</select></label></section>
        <section className="card stack s"><h2>Model</h2>{status.data ? <><div><Chip tone={status.data.ai.available ? "good" : "warn"}>{status.data.ai.available ? status.data.ai.model : "Offline mode"}</Chip></div><p className="small muted">{status.data.ai.detail}</p></> : <p className="muted">{status.error ? status.error.message : "Checking"}</p>}</section></aside></div></>;
}
