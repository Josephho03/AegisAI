import { existsSync, readFileSync } from "node:fs";

const file = new URL("../.env", import.meta.url);
const stored = existsSync(file) ? Object.fromEntries(readFileSync(file, "utf8").split("\n").filter((l) => /^\w+=/.test(l)).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)])) : {};
export const baseURL = process.env.BASE_URL ?? `http://localhost:${stored.WEB_PORT || 8080}`;
export const password = process.env.AEGIS_DEMO_PASSWORD ?? stored.AEGIS_DEMO_PASSWORD;
if (!password) throw new Error("No demo password. Run make setup, or set AEGIS_DEMO_PASSWORD.");
