import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CornerDownLeft, ShieldAlert, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, query } from "../api/client";
import type { IncidentRow, Paged } from "../api/types";
import { sentence } from "../utils/format";

export type Command = { label: string; hint?: string; icon: LucideIcon; run: () => void };

/** Everything within reach of the keyboard: pages, incidents and a few actions. */
export function Palette({ commands, onClose }: { commands: Command[]; onClose: () => void }) {
  const go = useNavigate(), ref = useRef<HTMLDialogElement>(null), [text, setText] = useState(""), [at, setAt] = useState(0);
  const found = useQuery({ queryKey: ["palette", text], queryFn: () => api<Paged<IncidentRow>>(`/incidents${query({ q: text, size: 5 })}`), enabled: text.trim().length > 1, placeholderData: keepPreviousData });
  useEffect(() => { const d = ref.current, back = document.activeElement as HTMLElement | null; d?.showModal(); return () => { d?.close(); back?.focus?.(); }; }, []);
  const items: Command[] = [...commands.filter((c) => c.label.toLowerCase().includes(text.trim().toLowerCase())),
    ...(text.trim().length > 1 ? found.data?.items ?? [] : []).map((i) => ({ label: i.title, hint: `${i.ref}, ${sentence(i.status).toLowerCase()}`, icon: ShieldAlert, run: () => go(`/incidents/${i.id}`) }))];
  const pick = (c?: Command) => { if (c) { onClose(); c.run(); } };
  useEffect(() => { document.getElementById(`cmd-${at}`)?.scrollIntoView({ block: "nearest" }); }, [at]);
  return <dialog ref={ref} className="palette" aria-label="Go to" onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}>
    <input autoFocus role="combobox" aria-expanded aria-controls="cmds" aria-activedescendant={`cmd-${at}`} aria-label="Search pages and incidents" placeholder="Search pages and incidents" value={text} onChange={(e) => { setText(e.target.value); setAt(0); }} onKeyDown={(e) => {
      if (e.key === "Enter") { e.preventDefault(); pick(items[at]); }
      const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
      if (step && items.length) { e.preventDefault(); setAt((at + step + items.length) % items.length); }
    }} />
    <ul id="cmds" role="listbox" aria-label="Results">{items.map((c, i) => <li key={`${c.label}${c.hint ?? ""}`} id={`cmd-${i}`} role="option" aria-selected={i === at} onPointerMove={() => setAt(i)} onClick={() => pick(c)}><c.icon size={17} aria-hidden /><span>{c.label}</span>{c.hint ? <span className="small faint">{c.hint}</span> : i === at && <CornerDownLeft className="small" size={14} aria-hidden style={{ marginLeft: "auto" }} />}</li>)}{!items.length && <li>Nothing matches</li>}</ul></dialog>;
}
