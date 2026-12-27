import { useEffect, useRef, type ReactNode } from "react";
import { still } from "../components/motion";
import type { NodeId, Scene } from "./engine";

export type Label = { id: NodeId | "core" | "intruder" | "staff"; name: string; note: string; tone: "" | "bad" | "warn" | "good" | "brass" };

/** The canvas with real buttons laid over it, so everything in the picture also works from the keyboard. */
export function Stage({ scene, labels, picked, onPick, inset, children }: { scene: Scene; labels: Label[]; picked: string; onPick: (id: string) => void; inset: { left: number; right: number; top: number; bottom: number }; children?: ReactNode }) {
  const box = useRef<HTMLDivElement>(null), canvas = useRef<HTMLCanvasElement>(null), tags = useRef(new Map<string, HTMLElement>());
  useEffect(() => {
    const root = box.current!, node = canvas.current!, g = node.getContext("2d");
    if (!g) return;
    scene.still = still();
    let frame = 0, last = performance.now(), seen = true;
    const size = () => {
      const r = root.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1), wide = r.width > 1060;
      node.width = Math.round(r.width * dpr); node.height = Math.round(r.height * dpr);
      scene.view = { w: r.width, h: r.height, ...(wide ? inset : { left: 0, right: 0, top: 64, bottom: 20 }) };
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    /** Labels sit above their thing. Where two would cover each other, the one further back moves up on a longer line. */
    const place = () => {
      const done: [number, number, number, number][] = [];
      for (const [id, tag] of [...tags.current].map(([id, tag]) => [id, tag, scene.anchor(id as NodeId)] as const).sort((a, b) => b[2][1] - a[2][1]).map(([id, tag]) => [id, tag] as const)) {
        const [at, y] = scene.anchor(id as NodeId), w = tag.offsetWidth / 2 + 3, h = tag.offsetHeight + 4, v = scene.view, x = Math.max(v.left + w - 8, Math.min(v.w - v.right - w + 8, at)); // never under a side panel
        let bottom = y;
        for (let i = 0; i < 6; i++) { const hit = done.find((r) => x - w < r[2] && x + w > r[0] && bottom - h < r[3] && bottom > r[1]); if (!hit) break; bottom = hit[1] - 1; }
        done.push([x - w, bottom - h, x + w, bottom]);
        tag.style.transform = `translate(${x.toFixed(1)}px, ${bottom.toFixed(1)}px) translate(-50%, -100%)`; tag.style.setProperty("--drop", `${Math.max(12, y - bottom + 12).toFixed(0)}px`);
      }
    };
    const paint = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000); last = now;
      if (seen && !document.hidden) {
        scene.step(dt); scene.draw(g);
        place();
      }
      if (!scene.still) frame = requestAnimationFrame(paint);
    };
    const resize = new ResizeObserver(() => { size(); if (scene.still) paint(performance.now()); });
    const watch = new IntersectionObserver(([e]) => { seen = e?.isIntersecting ?? true; });
    size(); resize.observe(root); watch.observe(root); frame = requestAnimationFrame(paint);
    // With reduced motion nothing runs by itself: the picture is redrawn only when something really changed.
    const tick = scene.still ? setInterval(() => paint(performance.now()), 400) : undefined;
    return () => { cancelAnimationFrame(frame); clearInterval(tick); resize.disconnect(); watch.disconnect(); };
  }, [scene, inset]);
  const drag = useRef({ on: false, x: 0, y: 0, moved: 0 });
  const place = (e: React.PointerEvent) => { const r = canvas.current!.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top] as const; };
  return <div ref={box} className="stage">
    <canvas ref={canvas} aria-hidden onPointerDown={(e) => { drag.current = { on: true, x: e.clientX, y: e.clientY, moved: 0 }; scene.hold(true); e.currentTarget.setPointerCapture(e.pointerId); }}
      onPointerMove={(e) => { const d = drag.current, [x, y] = place(e); if (d.on) { const dx = e.clientX - d.x, dy = e.clientY - d.y; d.x = e.clientX; d.y = e.clientY; d.moved += Math.abs(dx) + Math.abs(dy); scene.turn(dx, e.pointerType === "touch" ? 0 : dy); } else { scene.hover = scene.pick(x, y); e.currentTarget.style.cursor = scene.hover ? "pointer" : "grab"; } }}
      onPointerUp={(e) => { const d = drag.current; d.on = false; scene.hold(false); if (d.moved < 6) { const hit = scene.pick(...place(e)); onPick(hit ?? ""); } }} onPointerCancel={() => { drag.current.on = false; scene.hold(false); }} onPointerLeave={() => { scene.hover = null; }} />
    {labels.map((l) => <button key={l.id} ref={(n) => { if (n) tags.current.set(l.id, n); else tags.current.delete(l.id); }} type="button" className={`tag ${l.tone}`} aria-pressed={picked === l.id} onClick={() => onPick(picked === l.id ? "" : l.id)}
      onPointerEnter={() => { if (l.id in { identity: 1, portal: 1, documents: 1, helpdesk: 1 }) scene.hover = l.id as NodeId; }} onPointerLeave={() => { scene.hover = null; }} onFocus={() => { if (l.id !== "core" && l.id !== "intruder" && l.id !== "staff") scene.hover = l.id; }} onBlur={() => { scene.hover = null; }}><b>{l.name}</b><span>{l.note}</span></button>)}
    {children}</div>;
}
