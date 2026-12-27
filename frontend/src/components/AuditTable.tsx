import type { Audit } from "../api/types";
import { dateTime, words } from "../utils/format";
import { Chip } from "./ui";

export function AuditTable({ items }: { items: Audit[] }) {
  return <div className="tablewrap"><table className="stackable"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Reason</th><th>Hash</th></tr></thead><tbody>{items.map((a) => <tr key={a.id}><td className="nowrap">{dateTime(a.at)}</td><td data-l="Actor" className="break"><div>{a.actor}<div className="small faint">{a.role}</div></div></td><td data-l="Action"><span>{a.action.replace(".", ": ").replaceAll("_", " ")}<details className="small"><summary className="faint mono">{a.entity_id.slice(0, 16)}</summary><pre className="json">{JSON.stringify(a.details, null, 2)}</pre></details></span></td>
    <td data-l="Outcome"><Chip tone={a.outcome === "success" ? "good" : a.outcome === "denied" ? "warn" : "bad"}>{words(a.outcome)}</Chip></td><td data-l="Reason" className="muted">{a.reason || "—"}</td><td data-l="Hash" className="mono faint">{a.hash.slice(0, 10)}</td></tr>)}</tbody></table></div>;
}
