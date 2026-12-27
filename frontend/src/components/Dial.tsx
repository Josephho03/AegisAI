import { useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

export type Ring = { id: string; label: string; value: number; of: number };
export type Point = { id: string; label: string; health: string };
const RADII = [148, 128, 108, 88];
const at = (deg: number, r: number) => [200 + Math.cos(((deg - 90) * Math.PI) / 180) * r, 200 + Math.sin(((deg - 90) * Math.PI) / 180) * r] as const;

/** The shield as an instrument: one ring per stage of defense, filled by the share of incidents that
 *  got that far, with every system on the rim. The hand follows the pointer. */
export function Dial({ rings = [], points = [], active, onPick, children }: { rings?: Ring[]; points?: Point[]; active?: string; onPick?: (id: string | undefined) => void; children?: ReactNode }) {
  const ref = useRef<SVGSVGElement>(null), [tip, setTip] = useState<Point>();
  const aim = (e: React.PointerEvent) => {
    const box = ref.current!.getBoundingClientRect(), x = (e.clientX - box.left) / box.width - 0.5, y = (e.clientY - box.top) / box.height - 0.5;
    const s = ref.current!.style;
    s.setProperty("--px", x.toFixed(3)); s.setProperty("--py", y.toFixed(3)); s.setProperty("--aim", `${(Math.atan2(y, x) * 180) / Math.PI + 90}deg`);
  };
  const shown = rings.find((r) => r.id === active);
  const demo = !rings.length;
  return <svg ref={ref} className={`dial ${active ? "pick" : ""}`} viewBox="0 0 400 400" onPointerMove={aim} role={demo ? undefined : "group"} aria-hidden={demo || undefined} aria-label={demo ? undefined : "Defense dial"}>
    <g className="plane p1"><g className="turn">{Array.from({ length: 120 }, (_, i) => { const [x1, y1] = at(i * 3, 176), [x2, y2] = at(i * 3, i % 10 ? 181 : 188); return <line key={i} className="tick" x1={x1} y1={y1} x2={x2} y2={y2} />; })}</g><circle className="rim" cx="200" cy="200" r="176" /><circle className="rim" cx="200" cy="200" r="72" strokeDasharray="1 5" /></g>
    <g className="plane p2">{RADII.map((r, i) => {
      const ring = rings[i], share = demo ? [0.82, 0.64, 0.5, 0.36][i]! : ring && ring.of ? Math.min(1, ring.value / ring.of) : 0;
      return <g key={r} onPointerEnter={() => ring && onPick?.(ring.id)} onPointerLeave={() => onPick?.(undefined)}><circle className="track" cx="200" cy="200" r={r} />{share > 0 && <circle className={`arc ${i === 3 ? "proof" : ""} ${active === ring?.id && ring ? "on" : ""}`} pathLength={1} strokeDasharray={share >= 1 ? undefined : `${share} 1`} strokeLinecap="butt" cx="200" cy="200" r={r} transform={`rotate(${demo ? -90 + i * 47 : -90} 200 200)`} />}</g>;
    })}</g>
    <g className="plane p3"><path className="hand" d="m200 132 5 12-5 12-5-12z" />{demo && <path d="m200 158 13 42-13 42-13-42z" fill="var(--accent)" />}</g>
    {points.slice(0, 24).map((p, i, all) => { const [x, y] = at((i * 360) / all.length, 176); const bad = p.health === "degraded" || p.health === "unhealthy"; return <Link key={p.id} to={`/assets/${p.id}`} className={bad ? "bad" : p.health === "healthy" ? "" : "quiet"} aria-label={`${p.label}: ${p.health}`} onPointerEnter={() => setTip(p)} onPointerLeave={() => setTip(undefined)} onFocus={() => setTip(p)} onBlur={() => setTip(undefined)}>{bad && <circle className="halo" cx={x} cy={y} r="7" />}<circle className="node" cx={x} cy={y} r="7" /><circle cx={x} cy={y} r="16" style={{ fill: "transparent", stroke: "none" }} /></Link>; })}
    {!demo && (tip ? <><text x="200" y="198" fontSize={tip.label.length > 15 ? 14 : 18}>{tip.label.length > 20 ? `${tip.label.slice(0, 19)}…` : tip.label}</text><text className="sub" x="200" y="220">{tip.health}</text></> : shown ? <><text x="200" y="206" fontSize="38">{shown.value}</text><text className="sub" x="200" y="228">{shown.label}</text></> : children)}
  </svg>;
}
