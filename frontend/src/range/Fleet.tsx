import { useQuery } from "@tanstack/react-query";
import { Crosshair } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { SceneData, Systems } from "../api/types";
import { still } from "../components/motion";
import { age, plural } from "../utils/format";
import { arrange, type Look, MOST, Scene, type Site } from "./engine";
import { Stage, type Label } from "./Stage";
import { useTimeMachine } from "./timeline";

const ROOM = { left: 0, right: 0, top: 52, bottom: 36 };
type Item = { id: string; name: string; look: Look; note: string; tone: Label["tone"]; detail: string };

/** The user's own computers and repositories, drawn from what they last reported. */
export function Fleet({ d }: { d: Systems }) {
  const scenes = useQuery({ queryKey: ["scene", "24h"], queryFn: () => api<SceneData>("/scene?range=24h"), refetchInterval: 15_000 }).data, [picked, setPicked] = useState("");
  const items = useMemo((): Item[] => {
    const open = new Map((scenes?.incidents ?? []).filter((i) => !i.to).flatMap((i) => i.assets.map((a) => [a, i.ref] as const)));
    return [...d.computers.filter((c) => c.state !== "revoked").map((c): Item => { const base = { id: c.asset_id, name: c.name }, inc = open.get(c.asset_id);
      if (c.state === "waiting") return { ...base, look: "dark", note: "Waiting to connect", tone: "brass", detail: "Run its command on that computer." };
      if (inc || c.counts.changed) return { ...base, look: "hit", note: inc ? `${inc} is open` : `${plural(c.counts.changed, "file")} changed`, tone: "bad", detail: "Something differs from what you approved." };
      if (c.state === "offline") return { ...base, look: "dark", note: c.stopped_at ? "Sensor stopped" : "Silent", tone: "warn", detail: c.last_seen ? `Last heard from ${age(c.last_seen)} ago.` : "" };
      return c.counts.approved ? { ...base, look: "calm", note: "As approved", tone: "good", detail: `${plural(c.counts.approved, "file")} protected in ${c.folders.join(", ")}.` } : { ...base, look: "calm", note: "Not approved yet", tone: "warn", detail: "It reports, but AegisAI does not know yet what is good." }; }),
    ...d.repositories.map((r): Item => ({ id: r.asset_id, name: r.name.split("/").at(-1)!, look: open.has(r.asset_id) || r.drift.length ? "hit" : r.error ? "dark" : "calm", note: r.drift.length ? "Settings changed" : r.error ? "Could not be read" : r.approved ? "As approved" : "Not approved yet", tone: r.drift.length ? "bad" : r.approved && !r.error ? "good" : "warn", detail: `GitHub repository ${r.name}.` }))];
  }, [d, scenes]);
  const key = [...d.computers.filter((c) => c.state !== "revoked").map((c) => `${c.asset_id}|laptop`), ...d.repositories.map((r) => `${r.asset_id}|repo`)].join(","), [scene] = useState(() => new Scene([], false));
  const sites = useMemo((): Site[] => arrange(key.split(",").filter(Boolean).map((x) => { const [id = "", kind = "box"] = x.split("|"); return { id, kind: kind as Site["kind"] }; })), [key]);
  useEffect(() => { scene.place(sites); }, [scene, sites]);
  useEffect(() => { for (const i of items) scene.look(i.id, i.look); }, [scene, items, sites]);
  useTimeMachine(scene, scenes); // new events are drawn as they arrive
  const at = items.find((i) => i.id === picked), attacks = scenes?.events.filter((e) => e.hostile).length ?? 0;
  const labels: Label[] = [...items.slice(0, MOST).map(({ id, name, note, tone }) => ({ id, name: name.length > 22 ? `${name.slice(0, 21)}…` : name, note, tone })), { id: "core", name: "AegisAI", note: "Watching", tone: "brass" }, { id: "intruder", name: "Outside", note: attacks ? `${plural(attacks, "event")} of concern` : "Quiet", tone: attacks ? "warn" : "" }];
  const pick = (id: string) => { setPicked(id); scene.focus(id || null, true); };
  return <section className="scene3d fleet" aria-label="Your systems"><Stage scene={scene} labels={labels} picked={picked} onPick={pick} inset={ROOM} narrow={ROOM} />
    <div className="corner"><button className="btn ghost sm" onClick={() => { scene.recentre(); setPicked(""); }}><Crosshair size={14} aria-hidden />Reset view</button></div>
    <div className="nowline" aria-live="polite">{at ? <><b className={at.tone}>{at.name}</b> <span>{at.detail}</span> <button className="cite" onClick={() => document.getElementById(at.id)?.scrollIntoView({ behavior: still() ? "auto" : "smooth", block: "center" })}>Go to its card</button></> : picked === "intruder" ? <span>{attacks ? <>Refused sign-ins and changes in the last 24 hours. <Link to="/hunt">Search them</Link></> : "Nothing of concern in the last 24 hours."}</span> : <span>Click a system. Drag to turn the picture.</span>}</div></section>;
}
