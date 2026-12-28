import { useQuery } from "@tanstack/react-query";
import { Swords } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Scenarios, Technique } from "../api/types";
import { useLab } from "../app/session";
import { Chip, Load, PageHead } from "../components/ui";

type Cell = Technique & { detectors: { id: string; title: string; hits: number; kind: string }[]; hits: number };
type Data = { version: string; notice: string; techniques: number; ai: Cell[]; tactics: { id: string; key: string; name: string; techniques: number; seen: number; cells: Cell[] }[] };

/** The gaps are drawn as well as the hits. A map that only shows what you cover says nothing. */
export function Coverage() {
  const q = useQuery({ queryKey: ["coverage"], queryFn: () => api<Data>("/coverage") }), lab = useLab(), [at, setAt] = useState(""), attacks = useQuery({ queryKey: ["lab"], queryFn: () => api<Scenarios>("/lab/scenarios"), enabled: lab }).data?.items ?? [];
  return <><PageHead title="ATT&CK coverage">MITRE ATT&amp;CK is the shared list of how real attackers work. Bright cells are techniques a detector here can see. Every small square is one it cannot.</PageHead>
    <Load q={q} height={520}>{(d) => { const all = [...d.tactics.flatMap((t) => t.cells), ...d.ai], pick = all.find((c) => c.id === at) ?? [...all].sort((a, b) => b.hits - a.hits)[0], total = d.tactics.reduce((n, t) => n + t.techniques, 0), seen = d.tactics.reduce((n, t) => n + t.seen, 0);
      const cell = (c: Cell) => <button key={c.id} className={`cell ${c.hits ? "hit" : ""}`} aria-pressed={pick?.id === c.id} onClick={() => setAt(c.id)}><span className="mono">{c.id}</span><b>{c.name}</b>{c.hits > 0 && <small>{c.hits} seen</small>}</button>;
      return <div className="stack l"><div className="matrix" tabIndex={0} role="region" aria-label="Coverage by tactic">{d.tactics.map((t) => <section key={t.id}><h2><a href={`https://attack.mitre.org/tactics/${t.id}/`} target="_blank" rel="noreferrer">{t.name}</a></h2><p className="small muted">{t.seen} of {t.techniques}</p>{t.cells.map(cell)}<div className="gaps" role="img" aria-label={`${t.techniques - t.seen} techniques not covered`}>{Array.from({ length: Math.max(0, t.techniques - t.seen) }, (_, i) => <i key={i} />)}</div></section>)}
        {d.ai.length > 0 && <section className="ai"><h2><a href="https://atlas.mitre.org" target="_blank" rel="noreferrer">Attacks on AI</a></h2><p className="small muted">From MITRE ATLAS</p>{d.ai.map(cell)}</section>}</div>
        <div className="grid">{pick && <section className="card c7 stack"><div className="row between"><h2><span className="mono faint">{pick.id}</span> {pick.name}</h2><a href={pick.url} target="_blank" rel="noreferrer">Read about it at MITRE</a></div><ul className="stack s">{pick.detectors.map((x) => <li key={x.id} className="row between"><span>{x.title}<br /><span className="small faint mono">{x.id}</span></span><Chip tone={x.hits ? "bad" : ""}>{x.hits ? `${x.hits} seen` : "Watching"}</Chip></li>)}</ul>{attacks.some((s) => s.techniques.some((t) => t.id === pick.id)) && <div className="row tight"><span className="small muted">See it happen:</span>{attacks.filter((s) => s.techniques.some((t) => t.id === pick.id)).map((s) => <Link key={s.id} className="btn sm hostile" to={`/lab?attack=${s.id}`}><Swords size={14} aria-hidden />{s.id} {s.title}</Link>)}</div>}<Link to={`/hunt`} className="small">Search the events yourself</Link></section>}
          <section className="card c5 stack"><h2>How to read this</h2><p>AegisAI covers {seen} of {total} places on the map. That is normal for a tool that watches sign-ins, files and settings: it has no view of network traffic, memory or email.</p><p className="muted">{lab ? "This is the coverage of the practice lab. My systems has its own detectors and its own map." : "This is the coverage of My systems. A rule of your own appears here once you give it a technique."}</p><p className="muted">A covered cell means some forms of the technique are seen, not all of them. <Link to="/rules">Each rule says what it misses.</Link></p></section></div>
        <p className="small faint">ATT&amp;CK version {d.version}. {d.notice}</p></div>; }}</Load></>;
}
