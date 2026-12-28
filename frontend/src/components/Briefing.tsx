import { useMutation } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { post } from "../api/client";
import type { Overview } from "../api/types";
import { plural } from "../utils/format";
import { Notice, Thinking } from "./ui";

type Brief = { sentences: { text: string; facts: string[]; incident_id: string }[]; dropped: string[]; facts: { id: string; text: string }[]; by: string; fallback: boolean; note: string };

/** A handover note. Each sentence carries the records it was written from, and the server drops any number they do not contain. */
export function Briefing({ lines, source }: { lines: Overview["briefing"]["lines"]; source: string }) {
  const write = useMutation({ mutationFn: () => post<Brief>("/briefing") }), [cited, setCited] = useState<number>(), b = write.data;
  return <section className="card stack"><div className="row between"><h2>Shift briefing</h2><button className="btn sm" disabled={write.isPending} onClick={() => { setCited(undefined); write.mutate(); }}><Sparkles size={14} aria-hidden />{write.isPending ? "Writing…" : b ? "Write again" : "Write handover"}</button></div>
    {write.isPending && <Thinking label="Writing the handover…" />}{write.error && <Notice tone="bad">{write.error.message}</Notice>}
    {b ? <><ul className="stack s">{b.sentences.map((s, i) => <li key={i} className="observed"><button className="linkish" aria-expanded={cited === i} title="Show the records behind this" onClick={() => setCited(cited === i ? undefined : i)}>{s.text}</button>{cited === i && <ul className="small muted cited">{s.facts.map((f) => <li key={f}>{b.facts.find((x) => x.id === f)?.text ?? f}</li>)}{s.incident_id && <li><Link to={`/incidents/${s.incident_id}`}>Open the incident</Link></li>}</ul>}</li>)}</ul>
      {b.dropped.length > 0 && <p className="small muted">{plural(b.dropped.length, "sentence")} from the model removed because the records do not support them.</p>}<p className="small faint">{b.fallback ? "Written from stored records, no AI model." : `Written by ${b.by}. Every number was checked against the records.`} {b.note}</p></>
      : <>{lines.length ? <ul className="stack s">{lines.map((l, i) => <li key={i} className="observed">{l.incident_id ? <Link to={`/incidents/${l.incident_id}`}>{l.text}</Link> : l.asset_id ? <Link to={`/assets/${l.asset_id}`}>{l.text}</Link> : l.text}</li>)}</ul> : <p className="muted">Nothing needs explaining right now.</p>}<p className="small faint">{source}</p></>}</section>;
}
