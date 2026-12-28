import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api, query } from "../api/client";
import type { Action, Paged, Plan } from "../api/types";
import { ActionCard, ExpiredPlan } from "../components/ActionCard";
import { StartHere } from "../components/Spaces";
import { Empty, Load, PageHead, Pager, Tabs } from "../components/ui";

type Item = Action & { plan: Plan; incident: { id: string; ref: string; title: string; status: string } };
const QUEUES = [["awaiting", "Needs a decision"], ["executing", "Running"], ["failed", "Failed"], ["verified", "Verified"], ["rolled_back", "Rolled back"], ["denied", "Denied"]] as const;
const EMPTY: Record<string, string> = { awaiting: "No actions are waiting for a decision", executing: "Nothing is running", failed: "No failed actions", verified: "No verified actions yet", rolled_back: "Nothing has been rolled back", denied: "No denied actions" };

export function Response() {
  const [p, setP] = useSearchParams(), queue = p.get("queue") ?? "awaiting", page = Number(p.get("page")) || 1;
  const q = useQuery({ queryKey: ["actions", queue, page], queryFn: () => api<Paged<Item> & { counts: Record<string, number> }>(`/response/actions${query({ queue, page, size: 10 })}`), refetchInterval: 15_000 });
  return <><PageHead title="Response">Each approval covers one exact action. The worker checks everything again just before it runs.</PageHead>
    <Tabs value={queue} onChange={(id) => setP({ queue: id })} tabs={QUEUES.map(([id, label]) => ({ id, label: q.data ? `${label} (${q.data.counts[id] ?? 0})` : label }))} />
    <Load q={q}>{(d) => d.items.length ? <div className="stack l" style={{ maxWidth: 940 }}>{d.items.map((a, n) => <section key={a.id} className="stack s"><Link to={`/incidents/${a.incident.id}?tab=response`}>{a.incident.ref} {a.incident.title}</Link>{a.plan.expired && a.plan.id !== d.items[n - 1]?.plan.id && <ExpiredPlan incident={a.incident.id} />}<ActionCard action={a} incidentStatus={a.incident.status} planOpen={a.plan.status === "open" && !a.plan.expired} /></section>)}{d.total > 10 && <Pager page={page} size={10} total={d.total} onPage={(n) => setP({ queue, page: String(n) })} />}</div> : <div className="card"><Empty title={EMPTY[queue] ?? "Nothing here"}>{queue === "awaiting" && <StartHere />}</Empty></div>}</Load></>;
}
