import { useState } from "react";
import { post } from "../api/client";
import type { Finding } from "../api/types";
import { useCan } from "../app/session";
import { dateTime, duration, sentence } from "../utils/format";
import { useAct } from "./ActionCard";
import { Chip, Modal, Notice } from "./ui";

export function FindingsPanel({ finding, onCite }: { finding: Finding; onCite: (id: string) => void }) {
  const [passage, setPassage] = useState<string>();
  const can = useCan("investigate"), send = useAct("Feedback saved for offline review.");
  const b = finding.body, source = finding.retrieved.find((r) => r.id === passage);
  const cites = (ids: string[]) => <span className="row tight" style={{ marginTop: 6 }}>{ids.slice(0, 5).map((id) => <button key={id} className="cite" onClick={() => onCite(id)}>{id.slice(0, 10)}</button>)}{ids.length > 5 && <span className="small faint">and {ids.length - 5} more</span>}</span>;
  return <section className="card stack"><div className="row between"><h2>Investigation</h2>{finding.is_fallback ? <Chip tone="warn">Offline template, no AI</Chip> : <Chip tone="info">{finding.provider}: {finding.model}</Chip>}</div>
    {finding.grounding.provider_error && <Notice tone="warn">{finding.grounding.provider_error}. This is the offline fallback.</Notice>}
    {finding.status === "rejected" && <Notice tone="warn">An analyst marked this explanation as wrong.</Notice>}
    <p>{b.summary}</p>
    <div className="stack s"><h3>Observed facts</h3><ul className="stack s">{b.observed_facts.map((f, i) => <li key={i} className="observed">{f.text}{cites(f.evidence_ids)}</li>)}</ul></div>
    <div className="stack s"><h3>Interpretation, not proven</h3><ul className="stack s">{b.hypotheses.map((h, i) => <li key={i} className="interpreted"><div>{h.text}</div><div className="small muted">{sentence(h.confidence)} confidence. {h.ambiguity}</div>{cites(h.evidence_ids)}</li>)}</ul></div>
    {b.missing_evidence.length > 0 && <div className="stack s"><h3>Missing evidence</h3><ul className="stack s muted">{b.missing_evidence.map((m, i) => <li key={i}>{m}</li>)}</ul></div>}
    {b.recommendations.length > 0 && <div className="stack s"><h3>From the runbook</h3><ul className="stack s">{b.recommendations.map((r, i) => <li key={i}>{r.text}<div><button className="cite" onClick={() => setPassage(r.runbook_passage_id)}>{r.runbook_passage_id}</button></div></li>)}</ul></div>}
    <p className="small faint">{finding.grounding.kept} of {finding.grounding.claims} claims cite known evidence{finding.grounding.dropped_claims.length > 0 && `; ${finding.grounding.dropped_claims.length} removed`}. {dateTime(finding.created_at)}{finding.latency_ms > 0 && `, ${duration(finding.latency_ms / 1000)}`}.</p>
    {can && finding.status === "current" && <div className="row tight no-print"><span className="small muted">Is this explanation right?</span>{(["accurate", "partly_accurate", "wrong"] as const).map((l) => <button key={l} className="btn sm" disabled={send.isPending} onClick={() => send.mutate(() => post(`/findings/${finding.id}/feedback`, { label: l }))}>{sentence(l)}</button>)}</div>}
    {source && <Modal title={`${source.title}: ${source.section}`} onClose={() => setPassage(undefined)}><p>{source.text}</p><p className="mono faint">{source.id}</p></Modal>}</section>;
}
