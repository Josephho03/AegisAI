import { useState, type ReactNode } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

const axis = { stroke: "var(--border-strong)", tick: { fill: "var(--text-3)", fontSize: 12 }, tickLine: false } as const;
const tooltip = { contentStyle: { background: "var(--surface-raised)", border: "1px solid var(--border-strong)", borderRadius: 8, color: "var(--text)" }, labelStyle: { color: "var(--text-2)" }, itemStyle: { color: "var(--text)" }, isAnimationActive: false } as const;

export function Legend({ items }: { items: { label: string; color: string }[] }) {
  return <div className="row small muted">{items.map((i) => <span key={i.label} className="row tight"><i aria-hidden style={{ width: 14, height: 3, borderRadius: 2, background: i.color }} />{i.label}</span>)}</div>;
}

/** Every chart carries its own numbers as a table for keyboard and screen-reader users. */
export function Figure({ title, legend, head, rows, children }: { title: string; legend?: ReactNode; head: string[]; rows: (string | number)[][]; children: ReactNode }) {
  const [table, setTable] = useState(false);
  return <figure className="card"><div className="cardhead"><h2>{title}</h2><div className="row">{!table && legend}<button className="btn ghost sm" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Show chart" : "Show table"}</button></div></div>
    {table ? <div className="tablewrap" style={{ maxHeight: 300, overflow: "auto" }}><table><thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead><tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody></table></div> : children}</figure>;
}

export type Bucket = { t: string; events: number; signals: number; incidents: number };
export function TrendChart({ data, format }: { data: Bucket[]; format: (iso: string) => string }) {
  const summary = `${data.reduce((n, b) => n + b.events, 0)} events and ${data.reduce((n, b) => n + b.signals, 0)} failures, denials or mismatches`;
  return <div role="img" aria-label={summary}><ResponsiveContainer width="100%" height={196}><AreaChart data={data} syncId="trend" margin={{ left: -18, right: 8, top: 6 }}>
    <CartesianGrid stroke="var(--grid)" vertical={false} /><XAxis dataKey="t" {...axis} tickFormatter={format} minTickGap={44} /><YAxis {...axis} axisLine={false} allowDecimals={false} />
    <Tooltip {...tooltip} labelFormatter={(v) => format(String(v))} /><Area type="linear" dataKey="events" name="Events" stroke="var(--chart-1)" strokeWidth={2} fill="var(--chart-1)" fillOpacity={0.13} animationDuration={260} />
    <Area type="linear" dataKey="signals" name="Failures and denials" stroke="var(--chart-2)" strokeWidth={2} fill="var(--chart-2)" fillOpacity={0.2} animationDuration={260} /></AreaChart></ResponsiveContainer>
    <p className="small faint" style={{ margin: "8px 0 2px" }}>Incidents opened</p>
    <ResponsiveContainer width="100%" height={54}><BarChart data={data} syncId="trend" margin={{ left: -18, right: 8 }}><XAxis dataKey="t" hide /><YAxis {...axis} axisLine={false} allowDecimals={false} ticks={[0, Math.max(1, ...data.map((d) => d.incidents))]} />
      <Tooltip {...tooltip} cursor={{ fill: "var(--surface-raised)" }} labelFormatter={(v) => format(String(v))} /><Bar dataKey="incidents" name="Incidents" fill="var(--chart-3)" radius={[3, 3, 0, 0]} maxBarSize={18} isAnimationActive={false} /></BarChart></ResponsiveContainer></div>;
}

export function PrCurve({ data, base }: { data: { recall: number; precision: number }[]; base: number }) {
  return <div role="img" aria-label="Precision against recall for the Isolation Forest"><ResponsiveContainer width="100%" height={250}><LineChart data={data} margin={{ left: -14, right: 12, top: 8, bottom: 18 }}><CartesianGrid stroke="var(--grid)" />
    <XAxis type="number" dataKey="recall" domain={[0, 1]} {...axis} label={{ value: `Recall (random guessing would score ${base.toFixed(2)} precision)`, position: "insideBottom", offset: -12, fill: "var(--text-3)", fontSize: 12 }} /><YAxis type="number" domain={[0, 1]} {...axis} />
    <Tooltip {...tooltip} labelFormatter={(v) => `Recall ${Number(v).toFixed(2)}`} formatter={(v) => Number(v).toFixed(2)} /><Line dataKey="precision" name="Precision" stroke="var(--chart-1)" strokeWidth={2} dot={false} isAnimationActive={false} /></LineChart></ResponsiveContainer></div>;
}

export function Bars({ rows, max, format, color = "var(--chart-1)" }: { rows: { label: string; value: number | null }[]; max: number; format: (v: number) => string; color?: string }) {
  return <ul className="stack s">{rows.map((r) => <li key={r.label} style={{ display: "grid", gridTemplateColumns: "minmax(96px, 38%) 1fr 52px", gap: 12, alignItems: "center" }}><span className="muted">{r.label}</span>
    <span style={{ height: 9 }} aria-hidden><i style={{ display: "block", height: "100%", borderRadius: "0 4px 4px 0", background: color, width: `${max ? ((r.value ?? 0) / max) * 100 : 0}%`, minWidth: r.value ? 3 : 0 }} /></span><b className="num" style={{ fontWeight: 500 }}>{r.value === null ? "—" : format(r.value)}</b></li>)}</ul>;
}
