import { AlertTriangle, Check as CheckIcon, ChevronLeft, ChevronRight, CircleCheck, CircleDot, CircleX, Info, OctagonAlert, ShieldCheck, X } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import type { Check } from "../api/types";
import { sentence } from "../utils/format";

export function PageHead({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  useEffect(() => { document.title = `${title} · AegisAI`; }, [title]);
  return <header className="pagehead"><div><h1>{title}</h1>{children && <p>{children}</p>}</div>{actions && <div className="row no-print">{actions}</div>}</header>;
}

type Tone = "bad" | "warn" | "good" | "info" | "";
export function Chip({ tone = "", icon, children }: { tone?: Tone; icon?: ReactNode; children: ReactNode }) {
  return <span className={`chip ${tone}`}>{icon}{children}</span>;
}

const SEVERITY: Record<string, [Tone, typeof Info]> = { critical: ["bad", OctagonAlert], high: ["bad", AlertTriangle], medium: ["warn", CircleDot], low: ["info", Info] };
export function Severity({ level }: { level: string }) {
  const [tone, Icon] = SEVERITY[level] ?? ["", Info];
  return <Chip tone={tone} icon={<Icon size={13} aria-hidden />}>{sentence(level)}</Chip>;
}

const STATUS: Record<string, [Tone, typeof Info]> = {
  RESOLVED: ["good", ShieldCheck], VERIFIED: ["good", ShieldCheck], CONTAINED: ["info", CircleCheck], APPROVED: ["info", CheckIcon], FAILED: ["bad", CircleX], VERIFY_FAILED: ["bad", CircleX], BLOCKED: ["bad", CircleX],
  DENIED: ["bad", CircleX], ROLLBACK_PENDING: ["bad", AlertTriangle], AWAITING_APPROVAL: ["warn", CircleDot], PROPOSED: ["warn", CircleDot], ROLLED_BACK: ["warn", CircleDot], EXECUTING: ["info", CircleDot], VERIFYING: ["info", CircleDot],
  healthy: ["good", CircleCheck], degraded: ["warn", AlertTriangle], unhealthy: ["bad", CircleX], active: ["good", CircleCheck], suspended: ["warn", CircleX],
  completed: ["good", CircleCheck], solving: ["warn", CircleDot], abandoned: ["", CircleX], running: ["info", CircleDot], failed: ["bad", CircleX],
};
export function Status({ value }: { value: string }) {
  const [tone, Icon] = STATUS[value] ?? ["", CircleDot];
  return <Chip tone={tone} icon={<Icon size={13} aria-hidden />}>{value === "VERIFY_FAILED" ? "Checks failed" : sentence(value)}</Chip>;
}

export function Notice({ tone = "", children }: { tone?: "warn" | "bad" | "good" | ""; children: ReactNode }) {
  return <div className={`notice ${tone}`} role={tone === "bad" ? "alert" : undefined}>{children}</div>;
}

/** A model on this computer can need minutes, so the wait is counted and explained. */
export function Thinking({ label }: { label: string }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => { const t = setInterval(() => setSeconds((s) => s + 1), 1000); return () => clearInterval(t); }, []);
  return <p className="small muted thinking" role="status">{label}{seconds >= 3 && <span className="mono" aria-hidden> {seconds} s</span>}{seconds >= 8 && <> An AI model running on your own computer can take a few minutes.</>}</p>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><h3>{title}</h3>{children && <div style={{ maxWidth: "56ch" }}>{children}</div>}</div>;
}

type Q<T> = { data: T | undefined; error: Error | null; isPending: boolean; refetch: () => unknown };
export function Load<T>({ q, height = 220, children }: { q: Q<T>; height?: number; children: (data: T) => ReactNode }) {
  if (q.data !== undefined) return <>{q.error && <div style={{ marginBottom: 14 }}><Notice tone="warn">Showing the last data received. {q.error.message}</Notice></div>}{children(q.data)}</>;
  if (q.isPending) return <div className="skel" style={{ height }} role="status"><span className="sr">Loading</span></div>;
  return <div className="card"><Empty title="This could not be loaded">{q.error?.message}<div style={{ marginTop: 12 }}><button className="btn" onClick={() => q.refetch()}>Try again</button></div></Empty></div>;
}

export function Pager({ page, size, total, onPage }: { page: number; size: number; total: number; onPage: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return <div className="pager"><span>{total === 0 ? "No records" : `${(page - 1) * size + 1}–${Math.min(total, page * size)} of ${total}`}</span>
    <span className="row tight"><button className="btn sm" disabled={page <= 1} onClick={() => onPage(page - 1)}><ChevronLeft size={15} aria-hidden />Previous</button><button className="btn sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next<ChevronRight size={15} aria-hidden /></button></span></div>;
}

export function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: { id: T; label: string }[]; onChange: (value: T) => void }) {
  return <div className="seg" role="group" aria-label={label}>{options.map((o) => <button key={o.id} type="button" aria-pressed={o.id === value} onClick={() => onChange(o.id)}>{o.label}</button>)}</div>;
}

export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: string }[]; value: string; onChange: (id: string) => void }) {
  return <div className="tabs no-print" role="tablist" onKeyDown={(e) => {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    const next = tabs[(tabs.findIndex((t) => t.id === value) + step + tabs.length) % tabs.length];
    if (next) { onChange(next.id); (e.currentTarget.children[tabs.indexOf(next)] as HTMLElement).focus(); }
  }}>{tabs.map((t) => <button key={t.id} role="tab" aria-selected={t.id === value} tabIndex={t.id === value ? 0 : -1} onClick={() => onChange(t.id)}>{t.label}</button>)}</div>;
}

export function Diff({ lines }: { lines: string[] }) {
  if (!lines.length) return <p className="muted">Nothing to change: the current state already matches.</p>;
  return <div className="diff" tabIndex={0} role="region" aria-label="Before and after">{lines.map((line, i) => {
    const kind = line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : "";
    return <div key={i} className={kind}>{kind && <span className="sr">{kind === "add" ? "added " : "removed "}</span>}{line}</div>;
  })}</div>;
}

export function Checks({ items }: { items: Pick<Check, "name" | "passed" | "expected" | "observed">[] }) {
  return <ul className="checks">{items.map((c, i) => <li key={i}>
    {c.passed ? <CircleCheck size={17} className="ok" aria-label="Passed" /> : <CircleX size={17} className="no" aria-label="Failed" />}
    <div><div>{c.name}</div><div className="small faint mono break">{c.passed ? `observed ${clip(c.observed)}` : `expected ${clip(c.expected)}, observed ${clip(c.observed)}`}</div></div></li>)}</ul>;
}
const clip = (value: string) => (/^[0-9a-f]{64}$/.test(value) ? `${value.slice(0, 16)}…` : value);

export function Modal({ title, wide, onClose, children }: { title: string; wide?: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const node = ref.current;
    const back = document.activeElement as HTMLElement | null;
    node?.showModal();
    node?.querySelector<HTMLElement>("[data-first]")?.focus();
    return () => { node?.close(); back?.focus?.(); };
  }, []);
  return <dialog ref={ref} className={wide ? "wide" : undefined} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }}>
    <div className="inner"><div className="row between start" style={{ flexWrap: "nowrap" }}><h2 id={id}>{title}</h2><button type="button" className="btn ghost icon sm" onClick={onClose} aria-label="Close"><X size={17} /></button></div>{children}</div></dialog>;
}

/** Confirmation with a required, recorded reason. */
export function ReasonModal({ title, confirm, danger, initial = "", busy, onClose, onSubmit, children }: { title: string; confirm: string; danger?: boolean; initial?: string; busy?: boolean; onClose: () => void; onSubmit: (reason: string) => void; children?: ReactNode }) {
  const [reason, setReason] = useState(initial);
  const ok = reason.trim().length >= 3;
  return <Modal title={title} onClose={onClose}>{children}
    <label className="field"><span>Reason (saved in the audit log)</span><textarea className="input" value={reason} maxLength={1000} onChange={(e) => setReason(e.target.value)} /></label>
    <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={onClose}>Cancel</button><button className={`btn ${danger ? "danger" : "primary"}`} disabled={!ok || busy} title={ok ? undefined : "Write a short reason first"} onClick={() => onSubmit(reason.trim())}>{busy ? "Saving…" : confirm}</button></div></Modal>;
}

type Toast = { id: number; text: string; bad: boolean };
const ToastContext = createContext<(text: string, bad?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastContext);
export function Toasts({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const next = useRef(0);
  const drop = useCallback((id: number) => setItems((all) => all.filter((t) => t.id !== id)), []);
  const push = useCallback((text: string, bad = false) => {
    const id = ++next.current;
    setItems((all) => [...all.slice(-2), { id, text, bad }]);
    if (!bad) setTimeout(() => drop(id), 5000);
  }, [drop]);
  return <ToastContext.Provider value={push}>{children}<div className="toasts" aria-live="polite">{items.map((t) => <div key={t.id} className={`toast ${t.bad ? "bad" : ""}`}><span>{t.text}</span><button className="btn ghost icon sm" style={{ width: 28, minHeight: 26 }} aria-label="Dismiss" onClick={() => drop(t.id)}><X size={15} /></button></div>)}</div></ToastContext.Provider>;
}
