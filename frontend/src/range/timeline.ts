import { useEffect, useRef, useState } from "react";
import type { SceneData } from "../api/types";
import { still } from "../components/motion";
import type { Kind, Look, NodeId, Scene } from "./engine";
import { play } from "./sound";

export const kindOf = (type: string): Kind => (type === "computer" ? "laptop" : type === "code repository" ? "repo" : "box");
type Incident = SceneData["incidents"][number];
const ms = Date.parse;
/** Which incidents were open at a moment. */
export const openAt = (d: SceneData, t: number) => d.incidents.filter((i) => ms(i.from) <= t && (!i.to || ms(i.to) > t));
/** How every system stood at a moment. `null` means now, where the live health also counts. */
export function standing(d: SceneData, t: number | null): Map<NodeId, { look: Look; incident?: Incident }> {
  const at = t ?? ms(d.to), open = openAt(d, at), span = ms(d.to) - ms(d.from), out = new Map<NodeId, { look: Look; incident?: Incident }>();
  for (const s of d.systems) {
    const mine = open.find((i) => i.assets.includes(s.id)), healed = t !== null && d.incidents.find((i) => i.resolved && i.to && i.assets.includes(s.id) && ms(i.to) <= t && t - ms(i.to) < span * 0.04);
    out.set(s.id, mine ? { look: "hit", incident: mine } : healed ? { look: "safe", incident: healed } : { look: t === null && s.health === "unknown" ? "dark" : "calm" });
  }
  return out;
}

/** Moves through recorded time. Each event is drawn when its moment passes, and nothing in between is made up. */
export function useTimeMachine(scene: Scene, d: SceneData | undefined) {
  const [t, setT] = useState<number | null>(null), [playing, setPlaying] = useState(false), [speed, setSpeed] = useState("1"), pos = useRef(0), seen = useRef<{ key: string; last: number }>({ key: "", last: 0 });
  // What arrived since the last look is drawn once, so the picture also moves while nobody plays anything.
  useEffect(() => {
    if (!d) return;
    const key = d.systems.map((s) => s.id).join(), before = seen.current, last = Math.max(0, ...d.events.map((e) => ms(e.at)));
    if (before.key === key && t === null) d.events.filter((e) => ms(e.at) > before.last).slice(-14).forEach((e, i) => setTimeout(() => scene.event(e.asset, e.hostile, e.outcome === "failure" || e.outcome === "denied"), i * 160));
    seen.current = { key, last };
  }, [d, scene, t]);
  useEffect(() => {
    if (!playing || !d) return;
    const from = ms(d.from), to = ms(d.to), rate = (to - from) / (still() ? 6 : 26) * Number(speed); // at most 26 seconds for the whole stretch
    const moments = [...d.events.map((e) => ms(e.at)), ...d.incidents.flatMap((i) => [ms(i.from), ...(i.to ? [ms(i.to)] : [])])].sort((a, b) => a - b), soon = (to - from) * 0.012;
    let last = performance.now(), painted = 0, frame = 0;
    const step = (now: number) => {
      const before = pos.current, coming = moments.find((m) => m > before) ?? to, pace = coming - before > soon ? 7 : 1; // hours without any event pass faster
      const next = Math.min(to, before + ((now - last) / 1000) * rate * pace); last = now; pos.current = next;
      for (const e of d.events) { const at = ms(e.at); if (at > before && at <= next) { scene.event(e.asset, e.hostile, e.outcome === "failure" || e.outcome === "denied"); if (e.hostile) play("hostile"); } }
      for (const i of d.incidents) { if (ms(i.from) > before && ms(i.from) <= next) { scene.scan(); play("detect"); } if (i.resolved && i.to && ms(i.to) > before && ms(i.to) <= next) { i.assets.forEach((a) => scene.prove(a)); play("proven"); } }
      if (next >= to) { setPlaying(false); setT(null); return; }
      if (now - painted > 80) { painted = now; setT(next); }
      frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [playing, d, speed, scene]);
  return {
    t, playing, speed, setSpeed,
    start: () => { if (!d) return; if (t === null) { scene.clear(); pos.current = ms(d.from); setT(pos.current); } setPlaying(true); },
    pause: () => setPlaying(false), now: () => { setPlaying(false); setT(null); },
    seek: (to: number) => { if (!d) return; setPlaying(false); pos.current = to; setT(to >= ms(d.to) ? null : to); },
  };
}
