import { Check, ChevronDown, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { Computer } from "../api/types";
import { plural } from "../utils/format";
import { Cmd } from "./Cmd";
import { Seal } from "./motion";

type Step = { id: string; title: string; done: boolean; result: string; body: ReactNode; extra?: boolean };
const KEY = "aegis-setup";
export const hidden = (): string[] => { try { return JSON.parse(localStorage.getItem(KEY) ?? "[]") as string[]; } catch { return []; } };

/** What is left to do before a computer is really protected. Every tick comes from what its sensor reported, never from a click here. */
export function steps(c: Computer): Step[] {
  const windows = /windows/i.test(c.platform), python = windows ? "python" : "python3", folder = c.folders[0] ?? "the folder you chose", t = c.tried, open = !!t && !["RESOLVED", "DISMISSED", "FAILED"].includes(t.status);
  return [
    { id: "connect", title: "Connect it", done: c.state !== "waiting", result: "It is connected", body: <p>Choose <b>Get the command</b> on its card, and run that command on the computer. This page notices by itself.</p> },
    { id: "files", title: "Approve its files", done: c.counts.approved + c.counts.changed > 0, result: `${plural(c.counts.approved + c.counts.changed, "file")} protected`, body: c.counts.new ? <p>It found {plural(c.counts.new, "file")}. Choose <b>Approve all files</b> on its card. From then on, AegisAI knows what good looks like.</p> : <p>No files were found in {folder}. Put a small text file in there, and it shows up here within a few seconds.</p> },
    { id: "running", title: "Approve what runs on it", done: c.inventory.approved, result: "Accounts, open ports and startup items approved", body: <p>{c.inventory.reported_at ? <>Choose <b>See what runs</b> on its card, look through the list, and approve it. A new account or startup item then opens an incident.</> : "The first list arrives about a minute after connecting."}</p> },
    { id: "signins", title: "Let it see sign-ins", done: !!c.sources.signins && !c.sources.error, result: "Sign-ins are readable", extra: true, body: windows ? <p>{c.autostart ? <>Restart the computer once. Windows then lets the sensor read the sign-in records. If this step stays open after that, run the command of the next step again, in a PowerShell opened with <b>Run as administrator</b>.</> : "Windows hides its sign-in records from ordinary programs. The next step asks for permission to read them, and for nothing else."}</p> : <p>{c.sources.error || "The sign-in log could not be read yet."} On Linux, put <code>sudo</code> in front of the command that starts the sensor.</p> },
    { id: "auto", title: "Make it start by itself", done: c.autostart, result: "It starts with the computer", extra: true, body: <><p>Until then it only watches while its window is open. Stop it with <kbd>Ctrl</kbd> + <kbd>C</kbd>, then run this in your AegisAI folder{windows && <>, in a PowerShell opened with <b>Run as administrator</b></>}:</p><Cmd text={`${python} sensor/aegis_sensor.py --install${c.allow_restore ? " --allow-restore" : ""}`} /><p className="small muted">To undo it later, run the same command with <code>--uninstall</code>.</p></> },
    { id: "try", title: "See it catch something", done: t?.status === "RESOLVED", result: "It caught a change and put it back", body: open ? <p>It noticed. Open <Link to={`/incidents/${t.id}`}>{t.ref}</Link> and decide what happens: {c.allow_restore ? "choose Review and approve, and watch your original text come back." : "repairs are off on this computer, so put the file back yourself or accept the change."}</p> : <p>Pretend to be the attacker. Open a small text file in <span className="mono">{folder}</span>, change a word and save it. This step reacts within a minute. Use a file that you can afford to change.</p> },
  ];
}

export function FirstSteps({ c, onHide }: { c: Computer; onHide: () => void }) {
  const list = steps(c), left = list.filter((s) => !s.done), next = left.find((s) => !s.extra) ?? left[0], [open, setOpen] = useState<string>();
  const done = list.length - left.length, shown = open ?? next?.id;
  const hide = () => { onHide(); try { localStorage.setItem(KEY, JSON.stringify([...hidden(), c.id])); } catch { /* private window: it comes back next time */ } };
  return <section className="card firststeps" aria-label={`Set up ${c.name}`}><div className="fs-head">{left.length ? <svg viewBox="0 0 44 44" width="52" height="52" role="img" aria-label={`${done} of ${list.length} steps done`}><circle cx="22" cy="22" r="19" /><circle className="arc" cx="22" cy="22" r="19" pathLength={list.length} strokeDasharray={`${done} ${list.length}`} /><text x="22" y="26.5" textAnchor="middle">{done}/{list.length}</text></svg> : <Seal />}
    <div className="grow"><h2>{left.length ? `Set up ${c.name}` : `${c.name} is protected`}</h2><p className="muted">{left.length ? "Each step ticks itself off when the computer reports it." : "Every step is proven by what this computer reported."}</p></div><button className="btn ghost icon sm" aria-label={`Hide the steps for ${c.name}`} title="Hide these steps" onClick={hide}><X size={16} /></button></div>
    <ol>{list.map((s, i) => { const on = shown === s.id && !s.done; return <li key={s.id} className={s.done ? "done" : on ? "on" : ""}><button type="button" className="fs-step" disabled={s.done} aria-expanded={s.done ? undefined : on} onClick={() => setOpen(on ? "" : s.id)}><span className="tick" aria-hidden>{s.done ? <Check size={14} /> : i + 1}</span><span className="grow">{s.done ? s.result : s.title}{!s.done && s.extra && <span className="small faint"> (recommended)</span>}</span>{!s.done && <ChevronDown size={16} aria-hidden />}</button>{on && <div className="fs-body stack s">{s.body}</div>}</li>; })}</ol></section>;
}
