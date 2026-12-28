import { useEffect, useRef, useState } from "react";
import type { Beat } from "./story";

/** Where we are in the story of a run. Infinity is "the end", also when more steps are still arriving. A run launched here plays from the start; an older one opens at its end. */
export function usePlayback(id: string, beats: Beat[], fresh: boolean, onBeat: (b: Beat) => void) {
  const [s, set] = useState({ id: "", at: 0, playing: true }), [speed, setSpeed] = useState("1"), fire = useRef(onBeat);
  useEffect(() => { fire.current = onBeat; });
  if (s.id !== id && (fresh || beats.length)) set({ id, at: fresh ? 0 : beats.length, playing: true });
  const at = Math.min(s.at, beats.length);
  useEffect(() => {
    if (!s.playing || at >= beats.length) return;
    const timer = setTimeout(() => { fire.current(beats[at]!); set((x) => ({ ...x, at: at + 1 })); }, (at ? beats[at - 1]!.ms : 500) / Number(speed));
    return () => clearTimeout(timer);
  }, [at, beats, speed, s.playing]);
  return { at, playing: s.playing && at < beats.length, speed, setSpeed, seek: (n: number) => set((x) => ({ ...x, at: n >= beats.length ? Infinity : n, playing: false })), toggle: () => set((x) => ({ ...x, at: at >= beats.length ? 0 : at, playing: at >= beats.length || !x.playing })) };
}
