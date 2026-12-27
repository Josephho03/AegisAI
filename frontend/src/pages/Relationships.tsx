import "@xyflow/react/dist/style.css";
import { useQuery } from "@tanstack/react-query";
import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node, type NodeProps } from "@xyflow/react";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, query } from "../api/client";
import type { Graph, IncidentRow, Paged } from "../api/types";
import { EdgeRows } from "../components/EdgeTable";
import { StartHere } from "../components/Spaces";
import { Empty, Load, PageHead } from "../components/ui";
import { sentence } from "../utils/format";

type N = Node<{ label: string; kind: string }>;
function Entity({ data }: NodeProps<N>) {
  return <div className={`gnode ${data.kind}`}><Handle id="in-left" type="target" position={Position.Left} /><Handle id="in-right" type="target" position={Position.Right} /><small>{sentence(data.kind)}</small>{data.label}<Handle id="out-left" type="source" position={Position.Left} /><Handle id="out-right" type="source" position={Position.Right} /></div>;
}
const types = { entity: Entity };
const COLUMN: Record<string, number> = { incident: 0, asset: 1, resource: 2, identity: 3 };

/** Fixed columns by kind: the same evidence always draws the same picture. Assets that host
 *  resources come first, so sign-in lines to the other assets pass below the resource column. */
function layout(graph: Graph): { nodes: N[]; edges: Edge[] } {
  const column = (id: string) => COLUMN[graph.nodes.find((n) => n.id === id)?.kind ?? "resource"] ?? 2;
  const hosts = new Set(graph.edges.filter((e) => column(e.source_ref) === 1 && column(e.target_ref) === 2).map((e) => e.source_ref));
  const groups = [0, 1, 2, 3].map((c) => graph.nodes.filter((n) => (COLUMN[n.kind] ?? 2) === c).sort((a, b) => Number(hosts.has(b.id)) - Number(hosts.has(a.id)) || a.label.localeCompare(b.label)));
  const nodes = groups.flatMap((group, c) => group.map((n, i): N => { const row = c === 1 && hosts.size && !hosts.has(n.id) ? i - hosts.size + Math.max(hosts.size, groups[2]!.length) : i; return { id: n.id, type: "entity", position: { x: c * 330, y: row * 92 + (c === 3 ? 92 : 0) }, data: { label: n.label, kind: n.kind } }; }));
  const merged = new Map<string, Edge>();
  for (const e of graph.edges) {
    const key = `${e.source_ref}|${e.target_ref}`, old = merged.get(key);
    if (old) { if (!String(old.label).includes(e.relation)) old.label = `${String(old.label)}, ${e.relation}`; } else merged.set(key, { id: key, source: e.source_ref, target: e.target_ref, ...(column(e.source_ref) > column(e.target_ref) ? { sourceHandle: "out-left", targetHandle: "in-right" } : { sourceHandle: "out-right", targetHandle: "in-left" }), label: e.relation, data: { ids: [e.id] }, markerEnd: { type: MarkerType.ArrowClosed, color: "#a0968a" }, style: { stroke: "#7d7264", strokeDasharray: e.basis === "derived" ? "5 5" : undefined }, labelBgPadding: [5, 3] });
  }
  for (const e of merged.values()) { const parts = String(e.label).split(", "); if (parts.length > 2) e.label = `${parts.slice(0, 2).join(", ")} +${parts.length - 2}`; }
  return { nodes, edges: [...merged.values()] };
}

export default function Relationships() {
  const [p, setP] = useSearchParams(), incident = p.get("incident") ?? "", relation = p.get("relation") ?? "";
  const [selected, setSelected] = useState("");
  const list = useQuery({ queryKey: ["incidents", "graph"], queryFn: () => api<Paged<IncidentRow>>("/incidents?size=50") });
  const all = useQuery({ queryKey: ["graph", incident, ""], queryFn: () => api<Graph>(`/relationships${query({ incident_id: incident })}`) });
  const q = useQuery({ queryKey: ["graph", incident, relation], queryFn: () => api<Graph>(`/relationships${query({ incident_id: incident, relation })}`) });
  const drawn = useMemo(() => (q.data ? layout(q.data) : { nodes: [], edges: [] }), [q.data]);
  const set = (k: string, v: string) => setP((o) => { const n = new URLSearchParams(o); if (v) n.set(k, v); else n.delete(k); if (k === "incident") n.delete("relation"); return n; });
  const relations = [...new Set(all.data?.edges.map((e) => e.relation) ?? [])].sort();
  return <><PageHead title="Relationships">Every line comes from stored events. Solid lines were observed; dashed lines were derived from inventory.</PageHead>
    <div className="stack"><div className="filters"><select className="input" aria-label="Incident" value={incident} onChange={(e) => set("incident", e.target.value)}><option value="">Latest four incidents</option>{list.data?.items.map((i) => <option key={i.id} value={i.id}>{i.ref} {i.title}</option>)}</select>
      <select className="input" aria-label="Relation" value={relation} onChange={(e) => set("relation", e.target.value)}><option value="">All relations</option>{relations.map((r) => <option key={r}>{r}</option>)}</select>{selected && <button className="btn ghost" onClick={() => setSelected("")}>Clear selection</button>}</div>
      <Load q={q} height={540}>{(g) => g.nodes.length ? <><div className="card flush graph"><ReactFlow key={`${incident}${relation}${g.nodes.length}`} nodes={drawn.nodes} edges={drawn.edges} nodeTypes={types} fitView fitViewOptions={{ padding: "28px", minZoom: 0.55 }} minZoom={0.25} nodesConnectable={false} edgesFocusable={false} onNodeClick={(_, n) => setSelected(n.id)} onPaneClick={() => setSelected("")} preventScrolling={false}><Background color="#332f2a" gap={26} /><Controls showInteractive={false} /></ReactFlow></div>
        <section className="card flush"><div className="cardhead"><h2>{selected ? `Links for ${g.nodes.find((n) => n.id === selected)?.label ?? ""}` : "The same links as a list"}</h2></div><EdgeRows graph={{ ...g, edges: selected ? g.edges.filter((e) => e.source_ref === selected || e.target_ref === selected) : g.edges }} /></section></> : <div className="card"><Empty title="Nothing to draw yet">Relationships come from incident evidence. <StartHere /></Empty></div>}</Load></div></>;
}
