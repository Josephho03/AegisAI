export const time = (iso: string) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
export const dateTime = (iso: string) => new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const words = (value: string) => value.toLowerCase().replaceAll("_", " ");
export const sentence = (value: string) => { const w = words(value); return w.charAt(0).toUpperCase() + w.slice(1); };
/** Activity messages store raw states ("NEW → TRIAGED: reason"); show them as words. */
export const readable = (message: string) => message.replace(/^([A-Z_]+) → ([A-Z_]+)/, (_, a: string, b: string) => `${sentence(a)} → ${words(b)}`);
export const short = (hash: string | null | undefined) => (hash ? hash.slice(0, 12) : "—");
export const percent = (value: number | null | undefined, digits = 0) => (value === null || value === undefined ? "—" : `${(value * 100).toFixed(digits)}%`);
export function duration(seconds: number | null | undefined) {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 90) return `${seconds < 10 ? seconds.toFixed(1) : Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h`;
  return `${Math.round(seconds / 86400)} d`;
}
/** The online demo sets this to the time of its recording. */
export const clock = { now: () => Date.now() };
export const age = (iso: string) => duration(Math.max(0, (clock.now() - Date.parse(iso)) / 1000));
export const MODE: Record<string, string> = { manual: "Manual", rule_only: "Rules", ai_assisted: "AI-assisted" };
