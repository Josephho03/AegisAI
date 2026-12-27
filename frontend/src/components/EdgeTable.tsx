import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Graph } from "../api/types";
import { Chip, Empty, Load } from "./ui";

export function EdgeRows({ graph }: { graph: Graph }) {
  const name = (ref: string) => graph.nodes.find((n) => n.id === ref)?.label ?? ref;
  if (!graph.edges.length) return <Empty title="No relationships yet">They appear once an incident has evidence.</Empty>;
  return <div className="tablewrap"><table className="stackable"><thead><tr><th>From</th><th>Relation</th><th>To</th><th>Basis</th><th>Evidence</th></tr></thead><tbody>{graph.edges.map((e) => <tr key={e.id}><td className="title">{name(e.source_ref)}</td><td data-l="Relation" className="muted">{e.relation}</td><td data-l="To">{name(e.target_ref)}</td><td data-l="Basis"><Chip tone={e.basis === "observed" ? "info" : ""}>{e.basis}</Chip></td><td data-l="Evidence"><span className="row tight">{e.evidence_ids.slice(0, 3).map((id) => <Link key={id} className="cite" to={`/incidents/${e.incident_id}?tab=evidence&event=${id}`}>{id.slice(0, 10)}</Link>)}{e.evidence_ids.length > 3 && <span className="small faint">+{e.evidence_ids.length - 3}</span>}</span></td></tr>)}</tbody></table></div>;
}

export function EdgeTable({ incidentId }: { incidentId: string }) {
  const q = useQuery({ queryKey: ["graph", incidentId, ""], queryFn: () => api<Graph>(`/relationships?incident_id=${incidentId}`) });
  return <Load q={q}>{(g) => <section className="card flush"><div className="cardhead"><h2>Relationships in evidence</h2><Link to={`/relationships?incident=${incidentId}`}>Open as graph</Link></div><EdgeRows graph={g} /></section>}</Load>;
}
