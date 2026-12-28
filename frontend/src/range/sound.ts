/** Short tones made in the browser. Off until someone turns them on. */
import { kept } from "../utils/keep";
let ctx: AudioContext | null = null;
const TONES = { event: [520, 0.03, "triangle", 0.03], hostile: [150, 0.09, "sawtooth", 0.035], detect: [880, 0.14, "sine", 0.06], refuse: [96, 0.32, "square", 0.05], repair: [330, 0.22, "sine", 0.06], proven: [659, 0.5, "sine", 0.07] } as const;
export type Tone = keyof typeof TONES;
export function play(tone: Tone) {
  if (kept("aegis-sound") !== "1" || typeof AudioContext === "undefined") return;
  ctx ??= new AudioContext();
  const [hz, length, shape, volume] = TONES[tone], now = ctx.currentTime;
  for (const [i, f] of (tone === "proven" ? [hz, hz * 1.26, hz * 1.5] : [hz]).entries()) {
    const o = ctx.createOscillator(), g = ctx.createGain(), at = now + i * 0.09;
    o.type = shape; o.frequency.setValueAtTime(f, at);
    if (tone === "refuse") o.frequency.exponentialRampToValueAtTime(48, at + length);
    g.gain.setValueAtTime(volume, at); g.gain.exponentialRampToValueAtTime(0.0001, at + length);
    o.connect(g).connect(ctx.destination); o.start(at); o.stop(at + length);
  }
}
