/** Loaded only by `vite build --mode demo`: requests to /api/v1 are answered here and never leave the browser. */
import { clock } from "../src/utils/format";
import { Recording, START, type Place, type Tape } from "./server";

const KEY = "aegis-demo", files = import.meta.glob<{ default: Tape }>("./recording/*.json");
const open = async (name: string) => {
  const file = files[`./recording/${name}.json`];
  if (!file) throw new Error(`There is no recording called ${name}`);
  return (await file()).default;
};
const saved = (): Place => { try { return { ...START, ...(JSON.parse(sessionStorage.getItem(KEY) ?? "{}") as Partial<Place>) }; } catch { return START; } };
const remember = (p: Place) => { try { sessionStorage.setItem(KEY, JSON.stringify(p)); } catch { /* private window: a reload starts over */ } };
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

const recording = new Recording(open, saved(), remember);
try { await recording.ready(); } catch { recording.place = START; await recording.ready(); }
clock.now = () => recording.now;

const network = window.fetch.bind(window);
window.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url, at = url.indexOf("/api/v1/");
  if (at < 0) return network(input, init);
  const path = url.slice(at + 7), method = init?.method ?? "GET";
  if (method !== "GET") await pause(/hijack|draft|analyst|briefing/.test(path) ? 900 : 260);
  const r = method === "GET" ? recording.read(path) : await recording.send(path, JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
  return new Response(JSON.stringify(r.body), { status: r.status, headers: { "Content-Type": "application/json" } });
};

/** Nothing arrives by itself in a recording. */
class Silent extends EventTarget {
  onerror: (() => void) | null = null;
  constructor() { super(); setTimeout(() => this.dispatchEvent(new Event("ready"))); }
  close() {}
}
window.EventSource = Silent as unknown as typeof EventSource;
