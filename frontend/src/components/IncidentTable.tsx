import { ArrowDown, ArrowUp } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import type { IncidentRow } from "../api/types";
import { age, dateTime } from "../utils/format";
import { Severity, Status } from "./ui";

type Sort = { by: string; order: string; set: (by: string) => void };

export function IncidentTable({ items, compact, sort }: { items: IncidentRow[]; compact?: boolean; sort?: Sort }) {
  const go = useNavigate(), counted = items.some((i) => i.evidence_count !== undefined && i.evidence_count !== null);
  const head = (id: string, label: string) => <th aria-sort={sort?.by === id ? (sort.order === "asc" ? "ascending" : "descending") : undefined}>{sort ? <button onClick={() => sort.set(id)}>{label}{sort.by === id && (sort.order === "asc" ? <ArrowUp size={13} aria-hidden /> : <ArrowDown size={13} aria-hidden />)}</button> : label}</th>;
  return <div className="tablewrap"><table className="stackable"><thead><tr>{head("number", "Incident")}{head("severity", "Severity")}{head("status", "Status")}{!compact && <th>Asset</th>}{counted && <th className="num">Events</th>}{head("created", "Age")}<th>Next step</th></tr></thead>
    <tbody>{items.map((i) => <tr key={i.id} className="click" onClick={(e) => { if (!(e.target as HTMLElement).closest("a")) go(`/incidents/${i.id}`); }}>
      <td><Link className="title" to={`/incidents/${i.id}`}>{i.title}</Link><div className="small faint mono">{i.ref}</div></td><td data-l="Severity"><Severity level={i.severity} /></td><td data-l="Status"><Status value={i.status} /></td>
      {!compact && <td data-l="Asset">{i.assets.map((a) => a.name).join(", ")}</td>}{counted && <td data-l="Events" className="num">{i.evidence_count ?? "—"}</td>}<td data-l="Age" className="nowrap" title={dateTime(i.created_at)}>{age(i.created_at)}</td><td data-l="Next step" className="muted">{i.next_step}</td></tr>)}</tbody></table></div>;
}
