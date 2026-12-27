/** The full-screen instrument: sources on the bezel, your systems inside, one spark for each recorded event. */
export type Outcome = "ok" | "refused" | "alarm";
export type Body = { id: string; name: string; tone: "calm" | "bad" | "unknown" };
type Rgb = readonly [number, number, number];
const INK: Rgb = [222, 212, 196], BRASS: Rgb = [220, 180, 108], HOT: Rgb = [255, 95, 66], JADE: Rgb = [102, 203, 164], AMBER: Rgb = [238, 177, 100];
const c = (v: Rgb, a: number) => `rgba(${v[0]},${v[1]},${v[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
type Shot = { from: number; to: string; t: number; kind: Outcome; bend: number };
type Burst = { a: number; r: number; t: number; hue: Rgb; big: boolean };
const TAU = Math.PI * 2, BINS = 144;

/** A stable place on the bezel for each source. It separates sources; it does not show where they are in the world. */
export function bearing(source: string) {
  let h = 2166136261;
  for (let i = 0; i < source.length; i++) h = Math.imul(h ^ source.charCodeAt(i), 16777619);
  h ^= h >>> 15; h = Math.imul(h, 2246822519); h ^= h >>> 13;
  return ((h >>> 0) / 4294967296) * TAU;
}

export class Radar {
  still = false;
  bodies: Body[] = [];
  center = { value: "0", label: "" };
  marks = new Map<string, { n: number; ok: number; alarm: boolean }>();
  private bins = new Float32Array(BINS);
  private shown = new Float32Array(BINS);
  private hot = new Float32Array(BINS);
  private shots: Shot[] = [];
  private bursts: Burst[] = [];
  private clock = 0;
  private flash = 0;

  reset() { this.marks.clear(); this.bins.fill(0); this.shown.fill(0); this.hot.fill(0); this.shots = []; this.bursts = []; this.flash = 0; }
  hit(source: string, to: string, kind: Outcome) {
    const a = bearing(source), bin = Math.floor((a / TAU) * BINS) % BINS, m = this.marks.get(source) ?? { n: 0, ok: 0, alarm: false };
    m.n++; if (kind === "ok") m.ok++; if (kind === "alarm") m.alarm = true;
    this.marks.set(source, m);
    if (kind !== "ok") this.bins[bin]! += 1;
    if (m.alarm) this.hot[bin] = 1;
    if (kind === "alarm") this.flash = 1;
    if (!this.still) { this.shots.push({ from: a + (Math.random() - 0.5) * 0.02, to, t: 0, kind, bend: (Math.random() - 0.5) * 0.34 }); if (this.shots.length > 240) this.shots.shift(); }
  }
  step(dt: number) {
    this.clock += dt; this.flash *= Math.exp(-dt * 1.4);
    for (const s of this.shots) {
      s.t += dt / (s.kind === "ok" ? 1.5 : 0.95);
      if (s.t >= 1) this.bursts.push({ a: s.from + s.bend * 0.4, r: s.kind === "ok" ? 0 : 0.6, t: 0, hue: s.kind === "ok" ? JADE : s.kind === "alarm" ? HOT : AMBER, big: s.kind === "alarm" });
    }
    this.shots = this.shots.filter((s) => s.t < 1);
    for (const b of this.bursts) b.t += dt / (b.big ? 1.3 : 0.55);
    this.bursts = this.bursts.filter((b) => b.t < 1);
    const ease = this.still ? 1 : 1 - Math.exp(-dt * 6);
    for (let i = 0; i < BINS; i++) this.shown[i]! += (this.bins[i]! - this.shown[i]!) * ease;
  }
  draw(g: CanvasRenderingContext2D, w: number, h: number) {
    const R = Math.min(w, h) / 2.62, x0 = w / 2, y0 = h / 2, t = this.clock, at = (a: number, r: number) => [x0 + Math.sin(a) * r * R, y0 - Math.cos(a) * r * R] as const;
    g.clearRect(0, 0, w, h); g.lineCap = "round";
    if (R < 60) return;
    const ring = (r: number, style: string, width: number, from = 0, to = TAU) => { g.beginPath(); g.arc(x0, y0, r * R, from - Math.PI / 2, to - Math.PI / 2); g.strokeStyle = style; g.lineWidth = width; g.stroke(); };
    const wash = g.createRadialGradient(x0, y0, 0, x0, y0, R * 1.1);
    wash.addColorStop(0, c(BRASS, 0.09)); wash.addColorStop(0.6, c(BRASS, 0.025)); wash.addColorStop(1, "rgba(0,0,0,0)"); g.fillStyle = wash; g.fillRect(0, 0, w, h);
    for (const r of [0.2, 0.4, 0.8]) ring(r, c(INK, 0.055), 1);
    for (let i = 0; i < 12; i++) { const [ax, ay] = at((i / 12) * TAU, 0.62), [bx, by] = at((i / 12) * TAU, 0.985); g.beginPath(); g.moveTo(ax, ay); g.lineTo(bx, by); g.strokeStyle = c(INK, 0.045); g.lineWidth = 1; g.stroke(); }
    ring(1, c(BRASS, 0.5), 1.5); ring(0.975, c(BRASS, 0.14), 1);
    // the bezel counts what came from each direction
    const peak = Math.max(6, ...this.shown);
    for (let i = 0; i < BINS; i++) {
      const a = ((i + 0.5) / BINS) * TAU, v = this.shown[i]!, len = v > 0.05 ? 0.03 + 0.15 * Math.sqrt(v / peak) : i % 12 === 0 ? 0.026 : 0.012, [ax, ay] = at(a, 1.012), [bx, by] = at(a, 1.012 + len);
      g.beginPath(); g.moveTo(ax, ay); g.lineTo(bx, by); g.strokeStyle = this.hot[i] ? c(HOT, 0.95) : v > 0.05 ? c(AMBER, 0.85) : c(INK, 0.2); g.lineWidth = v > 0.05 ? Math.max(2, (TAU * R) / BINS - 3) : 1; g.lineCap = "butt"; g.stroke();
    }
    g.lineCap = "round";
    // the line that refused attempts break on
    ring(0.6, c(JADE, 0.3), 1.5);
    g.setLineDash([2, 10]); g.lineDashOffset = -t * 9; ring(0.625, c(JADE, 0.36), 2); g.setLineDash([]);
    if (this.flash > 0.02) { ring(0.6, c(HOT, this.flash * 0.7), 3); ring(1, c(HOT, this.flash), 2.5); }
    for (const b of this.bursts) { const e = 1 - (1 - b.t) ** 2; if (b.r) ring(b.r, c(b.hue, (1 - b.t) * 0.95), b.big ? 5 : 2.5, b.a - (b.big ? 0.5 : 0.13) * e, b.a + (b.big ? 0.5 : 0.13) * e); }

    const spots = new Map(this.bodies.map((b, i) => [b.id, this.bodies.length === 1 ? [x0, y0] as const : at(((i + 0.5) / this.bodies.length) * TAU, 0.4)]));
    for (const s of this.shots) {
      const end = s.kind === "ok" ? spots.get(s.to) ?? ([x0, y0] as const) : at(s.from + s.bend * 0.4, 0.6), start = at(s.from, 1), ctl = at(s.from + s.bend, 0.8), hue = s.kind === "ok" ? INK : s.kind === "alarm" ? HOT : AMBER;
      const pos = (u: number) => { const p = (1 - u) ** 2, q = 2 * (1 - u) * u, z = u * u; return [p * start[0] + q * ctl[0] + z * end[0], p * start[1] + q * ctl[1] + z * end[1]] as const; };
      for (let i = 0; i < 9; i++) { const u = s.t - i * 0.028, v = u - 0.03; if (v < 0) break; const [ax, ay] = pos(u), [bx, by] = pos(v); g.beginPath(); g.moveTo(ax, ay); g.lineTo(bx, by); g.strokeStyle = c(hue, (1 - i / 9) * 0.95); g.lineWidth = (s.kind === "alarm" ? 4 : 2.6) * (1 - i / 11); g.stroke(); }
    }
    // systems, or the one recorded server
    for (const b of this.bodies) {
      const [x, y] = spots.get(b.id)!, hue = b.tone === "bad" ? HOT : b.tone === "unknown" ? INK : BRASS, r = this.bodies.length > 9 ? 9 : 13;
      if (this.bodies.length === 1) continue;
      g.beginPath(); g.moveTo(x0 + (x - x0) * 0.46, y0 + (y - y0) * 0.46); g.lineTo(x, y); g.strokeStyle = c(hue, 0.16); g.lineWidth = 1; g.stroke();
      if (b.tone === "bad") { g.beginPath(); g.arc(x, y, r + 7 + Math.sin(t * 5) * 3, 0, TAU); g.strokeStyle = c(HOT, 0.55); g.stroke(); }
      g.beginPath(); for (let k = 0; k < 4; k++) { const a = (k / 4) * TAU, px = x + Math.sin(a) * r, py = y - Math.cos(a) * r; if (k) g.lineTo(px, py); else g.moveTo(px, py); } g.closePath();
      g.fillStyle = b.tone === "bad" ? c(HOT, 0.3) : "#1b1917"; g.fill(); g.strokeStyle = c(hue, b.tone === "unknown" ? 0.4 : 0.95); g.lineWidth = 1.6; g.stroke();
      if (this.bodies.length < 13 && R > 190) { g.font = "500 13px 'Hanken Grotesk Variable', sans-serif"; g.textAlign = "center"; g.fillStyle = c(INK, 0.82); g.fillText(b.name.length > 20 ? `${b.name.slice(0, 19)}…` : b.name, x, y + r + 18); }
    }
    g.textAlign = "center"; g.fillStyle = c(INK, 1); g.font = `500 ${Math.round(Math.max(26, R * 0.13))}px 'Saira Variable', sans-serif`; g.fillText(this.center.value, x0, y0 + R * 0.02);
    g.font = "400 13px 'Hanken Grotesk Variable', sans-serif"; g.fillStyle = c(INK, 0.66); g.fillText(this.center.label, x0, y0 + R * 0.02 + 22);
    // name the loudest sources beside their mark
    g.font = "400 12px 'IBM Plex Mono', monospace";
    const used: [number, number][] = [];
    for (const [name, m] of [...this.marks].filter(([, m]) => m.n > m.ok).sort((p, q) => q[1].n - p[1].n).slice(0, 9)) {
      const a = bearing(name), [x, y] = at(a, 1.21);
      if (used.some(([ux, uy]) => Math.abs(ux - x) < 120 && Math.abs(uy - y) < 15)) continue;
      used.push([x, y]); g.textAlign = Math.sin(a) > 0.25 ? "left" : Math.sin(a) < -0.25 ? "right" : "center"; g.fillStyle = m.alarm ? "#ff8c75" : c(INK, 0.6); const edge = g.textAlign === "left" ? w - x : g.textAlign === "right" ? x : w, fits = Math.min(22, Math.floor((edge - 6) / 7.3)); // 7.3 px a letter in this font
      if (fits > 5) g.fillText(name.length > fits ? `${name.slice(0, fits - 1)}…` : name, x, y + 4);
    }
  }
}
