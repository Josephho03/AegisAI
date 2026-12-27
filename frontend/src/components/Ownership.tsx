import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, post } from "../api/client";
import type { Incident } from "../api/types";
import { useCan } from "../app/session";
import { duration, sentence } from "../utils/format";
import { useAct } from "./ActionCard";

type Person = { id: string; name: string; role: string; me: boolean };
export const usePeople = () => useQuery({ queryKey: ["people"], queryFn: () => api<{ items: Person[] }>("/people"), staleTime: 60_000 });

export function Owner({ incident }: { incident: Incident }) {
  const people = usePeople(), can = useCan("investigate"), act = useAct(), mine = people.data?.items.find((p) => p.me), name = people.data?.items.find((p) => p.id === incident.assignee_id)?.name;
  const give = (user_id: string | null) => act.mutate(() => post(`/incidents/${incident.id}/assign`, { user_id }));
  if (!can) return <span className="small muted">{name ? `Owner: ${name}` : "No owner"}</span>;
  return <span className="row tight owner"><label className="row tight"><span className="small muted">Owner</span><select className="input" value={incident.assignee_id ?? ""} disabled={act.isPending} onChange={(e) => give(e.target.value || null)}><option value="">Nobody</option>{people.data?.items.filter((p) => p.role !== "viewer" || p.id === incident.assignee_id).map((p) => <option key={p.id} value={p.id}>{p.name}{p.me ? " (you)" : ""}</option>)}</select></label>{!incident.assignee_id && mine && <button className="btn ghost sm" onClick={() => give(mine.id)}>Take it</button>}</span>;
}

type Like = { id: string; ref: string; title: string; status: string; status_reason: string; because: string[]; resolved_seconds: number | null };
export function Similar({ id }: { id: string }) {
  const q = useQuery({ queryKey: ["similar", id], queryFn: () => api<{ items: Like[] }>(`/incidents/${id}/similar`) });
  if (!q.data?.items.length) return null;
  return <section className="card stack"><h2>Seen before</h2><ul className="stack s">{q.data.items.map((i) => <li key={i.id}><Link to={`/incidents/${i.id}`}>{i.ref}: {i.title}</Link><div className="small muted">{i.because.length ? `It has ${i.because.join(" and ")}. ` : "Similar evidence. "}{i.resolved_seconds !== null ? `Resolved in ${duration(i.resolved_seconds)}.` : `${sentence(i.status)}.`}</div></li>)}</ul></section>;
}
