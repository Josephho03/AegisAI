import { useEffect, useRef, useState, type ReactNode } from "react";

/** Pressing and holding arms it. The keyboard and assistive technology activate it with one press. */
export function HoldButton({ onFire, disabled, title, children }: { onFire: () => void; disabled?: boolean; title?: string; children: ReactNode }) {
  const [held, setHeld] = useState(false), [hint, setHint] = useState(false), timer = useRef<ReturnType<typeof setTimeout>>(undefined), fired = useRef(false);
  const stop = () => { clearTimeout(timer.current); setHeld(false); };
  useEffect(() => () => clearTimeout(timer.current), []);
  return <button type="button" className={`btn launch ${held ? "held" : ""}`} disabled={disabled} title={title} onContextMenu={(e) => e.preventDefault()}
    onPointerDown={(e) => { if (e.button !== 0 || disabled) return; fired.current = false; setHint(false); setHeld(true); timer.current = setTimeout(() => { fired.current = true; setHeld(false); onFire(); }, 650); }}
    onPointerUp={() => { if (!fired.current && held) setHint(true); stop(); }} onPointerLeave={stop} onPointerCancel={stop}
    onClick={(e) => { if (e.detail === 0 && !fired.current) onFire(); fired.current = false; }}><span>{children}</span><small aria-hidden>{held ? "Keep holding" : hint ? "Hold it a little longer" : "Hold to launch"}</small></button>;
}
