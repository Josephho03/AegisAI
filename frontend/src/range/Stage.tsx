import { useEffect, useRef, type ReactNode } from "react";
import { still } from "../components/motion";
import type { Scene } from "./engine";

export type Label = { id: string; name: string; note: string; tone: "" | "bad" | "warn" | "good" | "brass" };
export type Inset = { left: number; right: number; top: number; bottom: number };
const BARE: Inset = { left: 0, right: 0, top: 64, bottom: 20 };

/** The canvas with real buttons laid over it, so everything in the picture also works from the keyboard.
 *  `inset` is the room that panels take on a wide screen; below `wide` pixels the panels sit elsewhere. */
export function Stage({ scene, labels, picked, onPick, inset, wide = 1060, narrow = BARE, children }: { scene: Scene; labels: Label[]; picked: string; onPick: (id: string) => void; inset: Inset; wide?: number; narrow?: Inset; children?: ReactNode }) {
  const box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), tags = useRef(new Map<string, HTMLElement>());
  useEffect(() => {
    const root = box.current!, node = canvas.current!, g = node.getContext("2d");
    if (!g) return;
    scene.still = still();
    let frame = 0, last = performance.now(), seen = true;
    const size = () => {
      const r = root.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1);
      node.width = Math.round(r.width * dpr); node.height = Math.round(r.height * dpr);
      scene.view = { w: r.width, h: r.height, ...(r.width > wide ? inset : r.width < 520 ? { ...narrow, top: narrow.top + 26 } : narrow) };
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    /** Labels sit above their thing, or below it in the front row. Where two would cover each other, one moves on along a longer line. */
    const place = () => {
      const done: [number, number, number, number][] = [];
      for (const [tag, [at, y, low]] of [...tags.current].map(([id, tag]) => [tag, scene.anchor(id)] as const).sort((a, b) => Number(a[1][2]) - Number(b[1][2]) || b[1][1] - a[1][1])) {
        const w = tag.offsetWidth / 2 + 3, h = tag.offsetHeight + 4, v = scene.view, edge = (side: number) => (side ? -8 : 4); // never under a side panel, and never cut off
        let x = Math.max(v.left + w + edge(v.left), Math.min(v.w - v.right - w - edge(v.right), at));
        let bottom = low ? y + h : y;
        for (let i = 0; i < 6; i++) { const hit = done.find((r) => x - w < r[2] && x + w > r[0] && bottom - h < r[3] && bottom > r[1]); if (!hit) break; if (low || hit[1] - 1 - h < 2) x = at < (hit[0] + hit[2]) / 2 ? hit[0] - w - 2 : hit[2] + w + 2; else bottom = hit[1] - 1; }
        done.push([x - w, bottom - h, x + w, bottom]);
        tag.style.transform = `translate(${x.toFixed(1)}px, ${bottom.toFixed(1)}px) translate(-50%, -100%)`; tag.style.setProperty("--drop", `${Math.max(12, (low ? bottom - h - y : y - bottom) + 12).toFixed(0)}px`); tag.style.setProperty("--lean", `${Math.max(3 - w, Math.min(w - 3, at - x)).toFixed(0)}px`); tag.classList.toggle("low", low);
      }
    };
    const paint = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      if (seen && !document.hidden) { scene.step(dt); scene.draw(g); place(); }
      if (!scene.still) frame = requestAnimationFrame(paint);
    };
    const resize = new ResizeObserver(() => { size(); if (scene.still) paint(performance.now()); });
    const watch = new IntersectionObserver(([e]) => { seen = e?.isIntersecting ?? true; });
    size(); resize.observe(root); watch.observe(root); frame = requestAnimationFrame(paint);
    // With reduced motion nothing runs by itself: the picture is redrawn only when something really changed.
    const tick = scene.still ? setInterval(() => paint(performance.now()), 400) : undefined;
    return () => { cancelAnimationFrame(frame); clearInterval(tick); resize.disconnect(); watch.disconnect(); };
  }, [scene, inset, narrow, wide]);
  const drag = useRef({ on: false, x: 0, y: 0, moved: 0 });
  const place = (e: React.PointerEvent) => { const r = canvas.current!.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top] as const; };
  const hover = (id: string | null) => { scene.hover = id && scene.sites.some((s) => s.id === id) ? id : null; };
  return <div ref={box} className="stage">
    <canvas ref={canvas} aria-hidden onPointerDown={(e) => { drag.current = { on: true, x: e.clientX, y: e.clientY, moved: 0 }; scene.hold(true); e.currentTarget.setPointerCapture(e.pointerId); }}
      onPointerMove={(e) => { const d = drag.current, [x, y] = place(e); if (d.on) { const dx = e.clientX - d.x, dy = e.clientY - d.y; d.x = e.clientX; d.y = e.clientY; d.moved += Math.abs(dx) + Math.abs(dy); scene.turn(dx, e.pointerType === "touch" ? 0 : dy); } else { scene.hover = scene.pick(x, y); e.currentTarget.style.cursor = scene.hover ? "pointer" : "grab"; } }}
      onPointerUp={(e) => { const d = drag.current; d.on = false; scene.hold(false); if (d.moved < 6) { const hit = scene.pick(...place(e)); onPick(hit ?? ""); } }} onPointerCancel={() => { drag.current.on = false; scene.hold(false); }} onPointerLeave={() => { scene.hover = null; }} />
    {labels.map((l) => <button key={l.id} ref={(n) => { if (n) tags.current.set(l.id, n); else tags.current.delete(l.id); }} type="button" className={`tag ${l.tone}`} aria-pressed={picked === l.id} onClick={() => onPick(picked === l.id ? "" : l.id)}
      onPointerEnter={() => hover(l.id)} onPointerLeave={() => hover(null)} onFocus={() => hover(l.id)} onBlur={() => hover(null)}><b>{l.name}</b><span>{l.note}</span></button>)}
    {children}</div>;
}
