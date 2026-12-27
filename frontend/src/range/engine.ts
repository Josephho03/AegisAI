/** A small 3D scene drawn on a 2D canvas: the pretend company, the intruder outside it, and what each did.
 *  It draws only what the page tells it, and the page only tells it what the lab recorded. */

export type V3 = readonly [number, number, number];
export type NodeId = "identity" | "portal" | "documents" | "helpdesk";
export type Look = "calm" | "hit" | "busy" | "safe";
type Rgb = readonly [number, number, number];
type Hue = "ink" | "brass" | "hostile" | "jade";

const COLOR: Record<Hue, Rgb> = { ink: [222, 212, 196], brass: [220, 180, 108], hostile: [255, 95, 66], jade: [102, 203, 164] };
const rgba = (c: Rgb, a: number) => `rgba(${c[0]},${c[1]},${c[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
const mix = (a: Rgb, b: Rgb, t: number): Rgb => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
const clamp = (v: number, low: number, high: number) => Math.min(high, Math.max(low, v));

export const NODES: Record<NodeId, { at: V3; h: number }> = {
  identity: { at: [-2.7, 1.75, 0], h: 1.5 }, portal: { at: [-1.7, -2.1, 0], h: 1.75 }, documents: { at: [3.3, 2.0, 0], h: 1.0 }, helpdesk: { at: [3.9, -1.9, 0], h: 0.75 },
};
const IDS = Object.keys(NODES) as NodeId[];
const CORE: V3 = [0.7, 0.05, 0], INTRUDER: V3 = [-7.3, 0.0, 1.25], STAFF: V3 = [8.3, -0.4, 0.5];
const PLATE = { x0: -4.7, x1: 5.7, y0: -3.7, y1: 3.7 };
const WALL = 0.42;

export type Camera = { yaw: number; pitch: number; dist: number; x: number; y: number; z: number };
export type View = { w: number; h: number; left: number; right: number; top: number; bottom: number };
/** Screen x, screen y, nearness (bigger is closer) and the size of one world unit there. */
export function project(p: V3, cam: Camera, view: View): [number, number, number, number] {
  const rx = p[0] - cam.x, ry = p[1] - cam.y, rz = p[2] - cam.z;
  const x = rx * Math.cos(cam.yaw) - ry * Math.sin(cam.yaw), y = rx * Math.sin(cam.yaw) + ry * Math.cos(cam.yaw);
  const near = y * Math.cos(cam.pitch) + rz * Math.sin(cam.pitch), up = rz * Math.cos(cam.pitch) - y * Math.sin(cam.pitch);
  const wide = view.w - view.left - view.right, high = view.h - view.top - view.bottom;
  const unit = Math.min(wide / 15, high / 10.4) * (22 / Math.max(4, cam.dist - near));
  return [view.left + wide / 2 + x * unit, view.top + high / 2 - up * unit, near, unit];
}

type Packet = { from: V3; to: V3; lift: number; t: number; time: number; hue: Hue; bounce: boolean; node?: NodeId; stop: number; crossed: boolean; done?: () => void };
type Ring = { at: V3; t: number; time: number; size: number; hue: Hue };
type Spark = { p: [number, number, number]; v: [number, number, number]; t: number; time: number; hue: Hue };
type Piece = { near: number; draw: () => void };
const curve = (p: Packet, t: number): V3 => {
  const mid: V3 = [(p.from[0] + p.to[0]) / 2, (p.from[1] + p.to[1]) / 2, Math.max(p.from[2], p.to[2]) + p.lift], a = (1 - t) ** 2, b = 2 * (1 - t) * t, c = t * t;
  return [a * p.from[0] + b * mid[0] + c * p.to[0], a * p.from[1] + b * mid[1] + c * p.to[1], a * p.from[2] + b * mid[2] + c * p.to[2]];
};
const top = (id: NodeId): V3 => [NODES[id].at[0], NODES[id].at[1], NODES[id].h * 0.6];

export class Scene {
  cam: Camera = { yaw: -0.72, pitch: 0.74, dist: 22, x: -0.6, y: -0.2, z: 0.2 };
  view: View = { w: 1, h: 1, left: 0, right: 0, top: 0, bottom: 0 };
  still = false;
  hover: NodeId | null = null;
  private goal = { dist: 22, x: -0.6, y: -0.2 };
  private orbit = { yaw: 0, pitch: 0, vy: 0, vp: 0, held: false };
  private clock = 0;
  private packets: Packet[] = [];
  private rings: Ring[] = [];
  private sparks: Spark[] = [];
  private bumps: { x: number; y: number; t: number; hue: Hue }[] = [];
  private looks: Record<NodeId, Look> = { identity: "calm", portal: "calm", documents: "calm", helpdesk: "calm" };
  private level: Record<NodeId, { hit: number; busy: number; safe: number }> = { identity: { hit: 0, busy: 0, safe: 0 }, portal: { hit: 0, busy: 0, safe: 0 }, documents: { hit: 0, busy: 0, safe: 0 }, helpdesk: { hit: 0, busy: 0, safe: 0 } };
  private aimed: NodeId[] = [];
  private menace = 0;
  private attacking = false;
  private shield = 0;
  private sprites = new Map<Hue, HTMLCanvasElement>();

  look(id: NodeId, value: Look) { this.looks[id] = value; }
  aim(ids: NodeId[]) { this.aimed = ids; }
  attack(on: boolean) { this.attacking = on; }
  focus(id: NodeId | "intruder" | null) {
    const p = id === "intruder" ? INTRUDER : id ? NODES[id].at : null;
    this.goal = p ? { dist: 20.5, x: -0.75 + p[0] * 0.09, y: -0.2 + p[1] * 0.14 } : { dist: 22, x: -0.6, y: -0.2 };
  }
  hold(on: boolean) { this.orbit.held = on; }
  turn(dx: number, dy: number) {
    const o = this.orbit;
    o.vy = -dx * 0.0055; o.vp = dy * 0.004;
    o.yaw = clamp(o.yaw + o.vy, -1.5, 1.5); o.pitch = clamp(o.pitch + o.vp, -0.45, 0.6);
  }
  recentre() { this.orbit = { yaw: 0, pitch: 0, vy: 0, vp: 0, held: false }; this.focus(null); }
  clear() { this.packets = []; this.rings = []; this.sparks = []; this.bumps = []; this.shield = 0; }

  /** One recorded event: who it came from, where it went, and whether it got in. */
  event(node: NodeId, hostile: boolean, refused: boolean) {
    if (this.still) return;
    const from = hostile ? INTRUDER : STAFF, jitter = () => (Math.random() - 0.5) * 0.5;
    this.packets.push({ from, to: [top(node)[0] + jitter() * 0.6, top(node)[1] + jitter() * 0.6, top(node)[2]], lift: 1.6 + Math.random() * 1.6, t: 0, time: hostile ? 0.85 : 1.1, hue: hostile ? "hostile" : "ink", bounce: refused, node, stop: 1, crossed: false });
  }
  scan() { if (!this.still) this.rings.push({ at: CORE, t: 0, time: 2.1, size: 8, hue: "brass" }); }
  repair(node: NodeId) { if (!this.still) for (let i = 0; i < 9; i++) this.packets.push({ from: [CORE[0], CORE[1], 1.5], to: top(node), lift: 1.2, t: -i * 0.09, time: 0.9, hue: "brass", bounce: false, node, stop: 1, crossed: true }); }
  prove(node: NodeId) { if (!this.still) for (let i = 0; i < 3; i++) this.rings.push({ at: NODES[node].at, t: -i * 0.25, time: 1.3, size: 1.9, hue: "jade" }); }
  /** A request that the gateway refuses: it leaves the core and breaks on the shield. */
  refuse(node: NodeId) {
    if (this.still) { this.shield = 1; return; }
    this.packets.push({ from: [CORE[0], CORE[1], 1.5], to: top(node), lift: 0.5, t: 0, time: 1, hue: "hostile", bounce: true, stop: 0.42, crossed: true, done: () => { this.shield = 1; } });
  }

  step(dt: number) {
    this.clock += dt;
    const ease = (k: number) => (this.still ? 1 : 1 - Math.exp(-dt * k)), c = this.cam, o = this.orbit;
    if (!o.held) { o.yaw = clamp(o.yaw + o.vy, -1.5, 1.5); o.vy *= 0.93; o.vp *= 0.9; }
    c.yaw += (-0.72 + o.yaw + (this.still ? 0 : Math.sin(this.clock * 0.13) * 0.09) - c.yaw) * ease(5);
    c.pitch += (0.74 + o.pitch - c.pitch) * ease(5);
    c.dist += (this.goal.dist - c.dist) * ease(1.7); c.x += (this.goal.x - c.x) * ease(1.7); c.y += (this.goal.y - c.y) * ease(1.7);
    this.menace += ((this.attacking ? 1 : 0) - this.menace) * ease(2.5);
    this.shield *= this.still ? 1 : Math.exp(-dt * 0.9);
    for (const id of IDS) for (const k of ["hit", "busy", "safe"] as const) this.level[id][k] += ((this.looks[id] === k ? 1 : 0) - this.level[id][k]) * ease(k === "safe" ? 1.6 : 4);
    for (const p of this.packets) {
      p.t += dt / p.time;
      const at = curve(p, clamp(p.t, 0, 1));
      if (!p.crossed && p.t > 0 && at[0] > PLATE.x0 - WALL && at[0] < PLATE.x1 + WALL) { p.crossed = true; this.bumps.push({ x: at[0], y: at[1], t: 0, hue: p.hue }); }
      if (p.t >= p.stop) this.land(p, curve(p, p.stop));
    }
    this.packets = this.packets.filter((p) => p.t < p.stop);
    for (const list of [this.rings, this.sparks]) for (const r of list) r.t += dt / r.time;
    for (const s of this.sparks) { s.v[2] -= dt * 5; for (const i of [0, 1, 2] as const) s.p[i] += s.v[i] * dt; if (s.p[2] < 0.05) { s.p[2] = 0.05; s.v[2] *= -0.35; } }
    for (const b of this.bumps) b.t += dt / 0.9;
    this.rings = this.rings.filter((r) => r.t < 1); this.sparks = this.sparks.filter((s) => s.t < 1).slice(-160); this.bumps = this.bumps.filter((b) => b.t < 1);
  }
  private land(p: Packet, at: V3) {
    p.done?.();
    this.rings.push({ at: p.node && p.stop === 1 ? NODES[p.node].at : [at[0], at[1], 0], t: 0, time: 0.7, size: p.hue === "ink" ? 0.8 : 1.5, hue: p.hue });
    if (p.bounce && p.hue !== "ink") for (let i = 0; i < 9; i++) this.sparks.push({ p: [...at], v: [(Math.random() - 0.7) * 3.4, (Math.random() - 0.5) * 3.4, Math.random() * 2.6], t: 0, time: 0.5 + Math.random() * 0.5, hue: p.hue });
  }

  /** Where a label belongs, in pixels, and whether the thing is in front. */
  anchor(what: NodeId | "core" | "intruder" | "staff"): [number, number] {
    const p: V3 = what === "core" ? [CORE[0], CORE[1], 2.75] : what === "intruder" ? [INTRUDER[0], INTRUDER[1], 2.4] : what === "staff" ? [STAFF[0], STAFF[1], 1.25] : [NODES[what].at[0], NODES[what].at[1], NODES[what].h + 0.75];
    const [x, y] = project(p, this.cam, this.view);
    return [x, y];
  }
  pick(x: number, y: number): NodeId | null {
    let best: NodeId | null = null, far = 1.25;
    for (const id of IDS) {
      const [sx, sy, , unit] = project([NODES[id].at[0], NODES[id].at[1], NODES[id].h / 2], this.cam, this.view), d = Math.hypot(sx - x, sy - y) / unit;
      if (d < far) { far = d; best = id; }
    }
    return best;
  }

  draw(g: CanvasRenderingContext2D) {
    const { cam, view } = this, at = (p: V3) => project(p, cam, view), pieces: Piece[] = [], t = this.clock;
    g.clearRect(0, 0, view.w, view.h);
    g.lineJoin = "round"; g.lineCap = "round";
    const path = (points: V3[], close = true) => { g.beginPath(); points.forEach((p, i) => { const [x, y] = at(p); if (i) g.lineTo(x, y); else g.moveTo(x, y); }); if (close) g.closePath(); };
    const line = (points: V3[], style: string, width: number) => { path(points, false); g.strokeStyle = style; g.lineWidth = width; g.stroke(); };
    const circle = (c: V3, r: number, n = 48): V3[] => Array.from({ length: n + 1 }, (_, i) => [c[0] + Math.cos((i / n) * Math.PI * 2) * r, c[1] + Math.sin((i / n) * Math.PI * 2) * r, c[2]]);
    const glow = (p: V3, size: number, hue: Hue, a: number) => { const s = this.sprite(hue); if (!s || a < 0.01) return; const [x, y, , unit] = at(p), r = size * unit; g.globalAlpha = clamp(a, 0, 1); g.drawImage(s, x - r, y - r, r * 2, r * 2); g.globalAlpha = 1; };
    const quad = (points: V3[], fill: string, stroke = "", width = 1) => {
      const s = points.map(at), near = s.reduce((n, p) => n + p[2], 0) / s.length;
      pieces.push({ near, draw: () => { g.beginPath(); s.forEach(([x, y], i) => (i ? g.lineTo(x, y) : g.moveTo(x, y))); g.closePath(); g.fillStyle = fill; g.fill(); if (stroke) { g.strokeStyle = stroke; g.lineWidth = width; g.stroke(); } } });
    };
    const facing = (points: V3[]) => { const [a, b, c] = [at(points[0]!), at(points[1]!), at(points[2]!)]; return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]) > 0; };
    /** A solid block; only the sides that face the camera are drawn. */
    const block = (cx: number, cy: number, z: number, w: number, d: number, h: number, base: Rgb, edge: Rgb, ea: number, a = 1) => {
      const x0 = cx - w / 2, x1 = cx + w / 2, y0 = cy - d / 2, y1 = cy + d / 2, z1 = z + h, face = (pts: V3[], light: number) => { if (facing(pts)) quad(pts, rgba([base[0] * light, base[1] * light, base[2] * light], a), rgba(edge, ea), 1); };
      face([[x0, y1, z1], [x0, y0, z1], [x1, y0, z1], [x1, y1, z1]], 1.35);
      face([[x0, y1, z], [x0, y1, z1], [x1, y1, z1], [x1, y1, z]], 0.85); face([[x1, y0, z], [x1, y0, z1], [x0, y0, z1], [x0, y0, z]], 0.6);
      face([[x1, y1, z], [x1, y1, z1], [x1, y0, z1], [x1, y0, z]], 0.66); face([[x0, y0, z], [x0, y0, z1], [x0, y1, z1], [x0, y1, z]], 1);
    };
    const gem = (c: V3, rx: number, rz: number, spin: number, hue: Rgb, a: number, fill: number) => {
      const eq: V3[] = [0, 1, 2, 3].map((i) => [c[0] + Math.cos(spin + (i * Math.PI) / 2) * rx, c[1] + Math.sin(spin + (i * Math.PI) / 2) * rx, c[2]]), up: V3 = [c[0], c[1], c[2] + rz], down: V3 = [c[0], c[1], c[2] - rz];
      eq.forEach((p, i) => { const q = eq[(i + 1) % 4]!, l = 0.5 + 0.5 * Math.cos(spin + (i * Math.PI) / 2 + 0.6); quad([p, q, up], rgba(mix([24, 14, 11], hue, fill * (0.35 + l * 0.65)), a), rgba(hue, a * 0.8), 1); quad([q, p, down], rgba(mix([18, 11, 9], hue, fill * (0.15 + l * 0.4)), a), rgba(hue, a * 0.55), 1); });
    };

    // ground, brighter near the company
    for (let band = 0; band < 5; band++) {
      g.beginPath();
      for (let i = -15; i <= 15; i++) for (let j = -15; j < 15; j++) for (const flip of [false, true]) {
        const far = Math.hypot(flip ? j + 0.5 : i, flip ? i : j + 0.5);
        if (Math.floor(far / 3.2) !== band) continue;
        const [x1, y1] = at(flip ? [j, i, -0.12] : [i, j, -0.12]), [x2, y2] = at(flip ? [j + 1, i, -0.12] : [i, j + 1, -0.12]);
        g.moveTo(x1, y1); g.lineTo(x2, y2);
      }
      g.strokeStyle = rgba(COLOR.ink, [0.13, 0.1, 0.07, 0.042, 0.02][band]!); g.lineWidth = 1; g.stroke();
    }
    const pulse = 0.5 + 0.5 * Math.sin(t * 5);
    glow([INTRUDER[0], INTRUDER[1], 0.2], 3.4, "hostile", 0.12 + this.menace * (0.3 + pulse * 0.18));

    // the company's floor
    const { x0, x1, y0, y1 } = PLATE;
    const floor: V3[] = [[x0, y0, 0], [x1, y0, 0], [x1, y1, 0], [x0, y1, 0]];
    for (const [a, b] of [[floor[3]!, floor[2]!], [floor[0]!, floor[3]!], [floor[2]!, floor[1]!], [floor[1]!, floor[0]!]] as const) { path([a, b, [b[0], b[1], -0.22], [a[0], a[1], -0.22]]); g.fillStyle = "#100e0c"; g.fill(); g.strokeStyle = rgba(COLOR.brass, 0.18); g.stroke(); }
    path(floor); g.fillStyle = "rgba(30,27,24,0.94)"; g.fill(); g.strokeStyle = rgba(COLOR.brass, 0.55); g.lineWidth = 1.4; g.stroke();
    for (let i = 1; i < 14; i++) { const x = x0 + (i * (x1 - x0)) / 14; line([[x, y0, 0], [x, y1, 0]], rgba(COLOR.ink, 0.035), 1); }
    for (let i = 1; i < 10; i++) { const y = y0 + (i * (y1 - y0)) / 10; line([[x0, y, 0], [x1, y, 0]], rgba(COLOR.ink, 0.035), 1); }

    // cables from the core to every system, and the path the chosen attack will take
    for (const id of IDS) {
      const n = NODES[id].at, l = this.level[id], hue = l.safe > 0.4 ? COLOR.jade : l.hit > 0.3 ? COLOR.hostile : COLOR.brass, road: V3[] = [[CORE[0], CORE[1], 0.01], [n[0], CORE[1], 0.01], [n[0], n[1], 0.01]];
      line(road, rgba(COLOR.ink, 0.1), 5); g.setLineDash([3, 9]); g.lineDashOffset = -t * 14; line(road, rgba(hue, 0.35 + 0.45 * Math.max(l.hit, l.busy, l.safe)), 1.6); g.setLineDash([]);
      glow([n[0], n[1], 0.05], 1.9, l.hit > 0.3 ? "hostile" : l.safe > 0.3 ? "jade" : "brass", 0.05 + l.hit * (0.35 + pulse * 0.2) + l.safe * 0.24 + l.busy * 0.3 + (this.hover === id ? 0.2 : 0));
    }
    for (const id of this.aimed) {
      const p: Packet = { from: INTRUDER, to: top(id), lift: 2.2, t: 0, time: 1, hue: "hostile", bounce: false, stop: 1, crossed: true };
      g.setLineDash([2, 8]); g.lineDashOffset = -t * 26; line(Array.from({ length: 31 }, (_, i) => curve(p, i / 30)), rgba(COLOR.hostile, 0.5), 1.4); g.setLineDash([]);
    }
    for (const r of this.rings) if (r.t > 0) line(circle([r.at[0], r.at[1], 0.03], r.size * (1 - (1 - r.t) ** 2.2)), rgba(COLOR[r.hue], (1 - r.t) * 0.85), 1 + 2 * (1 - r.t));

    // the outer wall: a faint field that lights up where something passes through it
    const wall = (ax: number, ay: number, bx: number, by: number, n: number) => {
      for (let i = 0; i < n; i++) {
        const px = ax + ((bx - ax) * i) / n, py = ay + ((by - ay) * i) / n, qx = ax + ((bx - ax) * (i + 1)) / n, qy = ay + ((by - ay) * (i + 1)) / n;
        let hot = 0, hue: Hue = "brass";
        for (const b of this.bumps) { const d = Math.hypot((px + qx) / 2 - b.x, (py + qy) / 2 - b.y), v = Math.exp(-((d - b.t * 2.2) ** 2) * 1.6) * (1 - b.t); if (v > hot) { hot = v; if (b.hue === "hostile") hue = "hostile"; } }
        quad([[px, py, 0], [qx, qy, 0], [qx, qy, 0.85], [px, py, 0.85]], rgba(COLOR[hue], 0.035 + hot * 0.42), rgba(COLOR[hue], 0.07 + hot * 0.7), 1);
      }
      quad([[ax, ay, 0.85], [bx, by, 0.85], [bx, by, 0.87], [ax, ay, 0.87]], "rgba(0,0,0,0)", rgba(COLOR.brass, 0.32), 1);
    };
    const g0 = { x0: x0 - WALL, x1: x1 + WALL, y0: y0 - WALL, y1: y1 + WALL };
    wall(g0.x0, g0.y0, g0.x1, g0.y0, 16); wall(g0.x1, g0.y0, g0.x1, g0.y1, 12); wall(g0.x1, g0.y1, g0.x0, g0.y1, 16); wall(g0.x0, g0.y1, g0.x0, g0.y0, 12);

    this.systems(block, quad, t);

    // the intruder, and the staff entrance
    const shake = this.menace * 0.05, m = this.menace, spin = t * (0.5 + m * 2.4);
    gem([INTRUDER[0] + Math.sin(t * 31) * shake, INTRUDER[1] + Math.cos(t * 27) * shake, INTRUDER[2] + Math.sin(t * 1.3) * 0.08], 0.62 + m * 0.12, 1.02 + m * 0.2, spin, COLOR.hostile, 0.95, 0.3 + m * 0.5);
    for (let i = 0; i < 5; i++) { const a = -t * 0.8 + (i * Math.PI * 2) / 5; gem([INTRUDER[0] + Math.cos(a) * 1.35, INTRUDER[1] + Math.sin(a) * 1.35, INTRUDER[2] + Math.sin(t * 2 + i) * 0.25], 0.12, 0.24, -spin, COLOR.hostile, 0.55 + m * 0.4, 0.3 + m * 0.5); }
    for (const dx of [-0.3, 0.3]) block(STAFF[0] + dx, STAFF[1] + dx * 0.6, -0.1, 0.3, 0.3, 0.62, [70, 64, 56], COLOR.ink, 0.35);

    // the core: a brass gyroscope around the needle from the emblem
    block(CORE[0], CORE[1], 0, 1.7, 1.7, 0.16, [50, 45, 38], COLOR.brass, 0.6); block(CORE[0], CORE[1], 0.16, 1.15, 1.15, 0.12, [58, 52, 44], COLOR.brass, 0.5);
    const c: V3 = [CORE[0], CORE[1], 1.5];
    gem(c, 0.17, 0.62, t * 0.8, COLOR.brass, 1, 0.85);
    [[1.02, 0.35, 0.35], [0.84, 1.25, -0.6], [0.66, 2.05, 0.95]].forEach(([r = 1, tilt = 0, speed = 1]) => {
      const a = tilt + t * speed, seg = 40, pts: V3[] = Array.from({ length: seg + 1 }, (_, i) => { const u = (i / seg) * Math.PI * 2, x = Math.cos(u) * r, y = Math.sin(u) * r; return [c[0] + x * Math.cos(tilt) - y * Math.cos(a) * Math.sin(tilt), c[1] + x * Math.sin(tilt) + y * Math.cos(a) * Math.cos(tilt), c[2] + y * Math.sin(a)]; });
      for (let i = 0; i < seg; i += 2) { const three = [pts[i]!, pts[i + 1]!, pts[i + 2]!], near = at(three[1]!)[2]; pieces.push({ near, draw: () => line(three, rgba(COLOR.brass, near > at(c)[2] ? 0.95 : 0.42), 2) }); }
    });
    if (this.shield > 0.02) { // the plate a refused request breaks on
      const s = this.shield, dir = [-0.88, 0.47] as const, p: V3 = [CORE[0] + dir[0] * 1.5, CORE[1] + dir[1] * 1.5, 1.35];
      quad(Array.from({ length: 6 }, (_, i): V3 => { const u = (i / 6) * Math.PI * 2, w = Math.cos(u) * 1.05; return [p[0] - dir[1] * w, p[1] + dir[0] * w, p[2] + Math.sin(u) * 1.05]; }), rgba(COLOR.jade, 0.3 * s), rgba(COLOR.jade, Math.min(1, s * 1.4)), 2.2);
    }

    // proof: a dome that closes from the ground up
    for (const id of IDS) {
      const l = this.level[id], n = NODES[id].at, r = 1.45, z = n[2];
      if (l.safe < 0.02) continue;
      for (let k = 0; k < 14; k++) { const a = (k / 14) * Math.PI * 2, reach = (l.safe * Math.PI) / 2, pts: V3[] = Array.from({ length: 9 }, (_, i) => { const u = (i / 8) * reach; return [n[0] + Math.cos(a) * Math.cos(u) * r, n[1] + Math.sin(a) * Math.cos(u) * r, z + Math.sin(u) * r * 1.2]; }); const near = at(pts[3]!)[2]; pieces.push({ near, draw: () => line(pts, rgba(COLOR.jade, 0.42 * l.safe), 1) }); }
      for (let k = 0; k < 5; k++) { const u = (k / 5) * (Math.PI / 2); if (u < (l.safe * Math.PI) / 2) { const ring = circle([n[0], n[1], z + Math.sin(u) * r * 1.2], Math.cos(u) * r, 32); pieces.push({ near: at([n[0], n[1], z + Math.sin(u) * r])[2] + 0.6, draw: () => line(ring, rgba(COLOR.jade, (k ? 0.34 : 0.9) * l.safe), k ? 1 : 2) }); } }
    }
    pieces.sort((a, b) => a.near - b.near).forEach((p) => p.draw());

    // moving light goes on top
    g.globalCompositeOperation = "lighter";
    glow(c, 1.9, "brass", 0.2 + 0.05 * Math.sin(t * 2)); glow(INTRUDER, 1.7, "hostile", 0.16 + m * 0.4);
    for (const id of IDS) glow([NODES[id].at[0], NODES[id].at[1], NODES[id].h * 0.6], 1.5, "hostile", this.level[id].hit * (0.2 + pulse * 0.16));
    for (const p of this.packets) if (p.t > 0) for (let i = 0; i < 13; i++) { const u = p.t - i * 0.02; if (u > 0) glow(curve(p, u), (i ? 0.17 : 0.36) * (1 - i / 16), p.hue, (p.hue === "ink" ? 0.55 : 1) * (1 - i / 13)); }
    for (const s of this.sparks) glow(s.p, 0.13 * (1 - s.t), s.hue, 1 - s.t);
    g.globalCompositeOperation = "source-over";
  }

  private systems(block: (cx: number, cy: number, z: number, w: number, d: number, h: number, base: Rgb, edge: Rgb, ea: number, a?: number) => void, quad: (p: V3[], fill: string, stroke?: string, width?: number) => void, t: number) {
    for (const id of IDS) {
      const l = this.level[id], [x, y] = NODES[id].at, lit = this.hover === id ? 0.25 : 0, edge = mix(mix(mix(COLOR.ink, COLOR.hostile, l.hit), COLOR.jade, l.safe), COLOR.brass, l.busy), ea = 0.34 + lit + 0.5 * Math.max(l.hit, l.safe, l.busy), base = mix([56, 51, 45], [92, 38, 28], l.hit * 0.75);
      const shake = l.hit * 0.018 * Math.sin(t * 40 + x);
      const lamp = (p: V3[], a: number) => quad(p, rgba(edge, a), "");
      block(x, y, 0, 1.9, 1.7, 0.1, [44, 40, 35], edge, ea * 0.7);
      if (id === "identity") { // a vault door tower
        for (const [i, s] of [1.25, 1.02, 0.78].entries()) block(x + shake * i, y, 0.1 + i * 0.44, s, s, 0.38, base, edge, ea);
        for (let i = 0; i < 3; i++) { const s = [1.25, 1.02, 0.78][i]! / 2 + 0.004, z = 0.24 + i * 0.44; lamp([[x - s * 0.7, y + s, z], [x + s * 0.7, y + s, z], [x + s * 0.7, y + s, z + 0.07], [x - s * 0.7, y + s, z + 0.07]], 0.55 + 0.35 * Math.sin(t * 2.2 + i)); }
      } else if (id === "portal") { // a rack of servers
        for (let i = 0; i < 5; i++) { block(x + shake * (i % 2 ? 1 : -1), y, 0.1 + i * 0.32, 1.35, 0.85, 0.27, base, edge, ea); const z = 0.2 + i * 0.32; for (let k = 0; k < 5; k++) lamp([[x - 0.55 + k * 0.17, y + 0.43, z], [x - 0.46 + k * 0.17, y + 0.43, z], [x - 0.46 + k * 0.17, y + 0.43, z + 0.08], [x - 0.55 + k * 0.17, y + 0.43, z + 0.08]], Math.sin(t * (3 + i) + k * 2.1 + i * 4) > 0 ? 0.95 : 0.2); }
      } else if (id === "documents") { // a stack of sheets, slightly turned
        for (let i = 0; i < 6; i++) block(x + (l.hit > 0.3 && i === 5 ? 0.12 * Math.sin(t * 3) : 0) + (i % 2) * 0.05, y - (i % 3) * 0.04, 0.12 + i * 0.13, 1.35, 1.0, 0.055, i === 5 ? mix([120, 112, 100], [190, 72, 50], l.hit) : base, edge, ea);
      } else { // a desk with one ticket floating above it
        block(x, y, 0.1, 1.45, 0.95, 0.24, base, edge, ea);
        const z = 0.86 + Math.sin(t * 1.6) * 0.06; quad([[x - 0.42, y + 0.1, z - 0.24], [x + 0.42, y + 0.1, z - 0.24], [x + 0.42, y - 0.02, z + 0.28], [x - 0.42, y - 0.02, z + 0.28]], rgba(mix([80, 73, 64], [150, 52, 36], l.hit), 0.96), rgba(edge, ea + 0.2), 1.3);
        for (let i = 0; i < 3; i++) lamp([[x - 0.3, y + 0.075 - i * 0.03, z - 0.1 + i * 0.13], [x + (i === 1 ? 0.12 : 0.3), y + 0.075 - i * 0.03, z - 0.1 + i * 0.13], [x + (i === 1 ? 0.12 : 0.3), y + 0.07 - i * 0.03, z - 0.06 + i * 0.13], [x - 0.3, y + 0.07 - i * 0.03, z - 0.06 + i * 0.13]], 0.6);
      }
    }
  }
  private sprite(hue: Hue) {
    let s = this.sprites.get(hue);
    if (!s) {
      s = document.createElement("canvas"); s.width = s.height = 96;
      const g = s.getContext("2d"); if (!g) return null;
      const f = g.createRadialGradient(48, 48, 0, 48, 48, 48);
      f.addColorStop(0, rgba(mix(COLOR[hue], [255, 255, 255], 0.45), 1)); f.addColorStop(0.18, rgba(COLOR[hue], 0.75)); f.addColorStop(0.5, rgba(COLOR[hue], 0.17)); f.addColorStop(1, rgba(COLOR[hue], 0));
      g.fillStyle = f; g.fillRect(0, 0, 96, 96); this.sprites.set(hue, s);
    }
    return s;
  }
}
