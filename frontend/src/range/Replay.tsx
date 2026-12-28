import { Crosshair, Maximize2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { Evidence, Incident } from "../api/types";
import { useLab } from "../app/session";
import { time } from "../utils/format";
import { NAMES } from "./company";
import { arrange, COMPANY, Scene } from "./engine";
import { DOING, labelFor } from "./labels";
import { Phases, Reel } from "./Reel";
import { Stage, type Label } from "./Stage";
import { story } from "./story";
import { kindOf } from "./timeline";
import { useStory } from "./useStory";

const ROOM = { left: 0, right: 0, top: 46, bottom: 34 };
/** One incident as a recording: its evidence, what was decided, and how it ended. */
export function Replay({ incident: i, evidence: e }: { incident: Incident; evidence: Evidence }) {
  const lab = useLab(), [scene] = useState(() => new Scene(lab ? COMPANY : arrange(e.systems.map((s) => ({ id: s.id, kind: kindOf(s.type) }))), lab)), [picked, setPicked] = useState("");
  const names = useMemo(() => Object.fromEntries(i.identities.map((p) => [p.id, p.name])), [i.identities]);
  const beats = useMemo(() => story({ status: "completed", events: e.events, detections: e.detections, timeline: e.activity, incidents: [{ id: i.id, ref: i.ref, incident_type: i.incident_type, asset_ids: e.systems.map((s) => s.id) }] }, null, names), [e, i.id, i.ref, i.incident_type, names]);
  const p = useStory(scene, i.id, beats, false), over = i.status === "RESOLVED" && p.ended, waiting = p.ended && i.status === "AWAITING_APPROVAL", name = (id: string) => NAMES[id] ?? e.systems.find((s) => s.id === id)?.name ?? id;
  const labels: Label[] = [...scene.sites.map((s) => labelFor(s.id, name(s.id), p.now, false, e.systems.some((x) => x.id === s.id) ? "In the evidence" : "Not involved")), { id: "core", name: "AegisAI", note: p.playing ? DOING[p.now.phase ?? "attack"] : waiting ? "Waiting for you" : "Watching", tone: "brass" }, { id: "intruder", name: lab ? "Intruder" : "Outside", note: p.attacking ? "Attacking" : "", tone: p.attacking ? "bad" : "" }, ...(lab ? [{ id: "staff", name: "Staff", note: "Normal work", tone: "" } as Label] : [])];
  if (!beats.length) return null;
  return <section className="scene3d replay" aria-label="Replay of this incident"><Stage scene={scene} labels={labels} picked={picked} onPick={(x) => { setPicked(x); scene.focus(x || null, true); }} inset={ROOM} narrow={ROOM} />
    <div className="nowline" aria-live="off">{p.current && <><time>{time(p.current.at)}</time> <b className={p.current.tone}>{p.current.tag}</b> <span>{p.current.text}</span></>}</div>
    <div className="corner">{i.run && <Link className="btn ghost sm" to={`/lab?${i.run.scenario === "CUSTOM" ? "view=build&" : ""}run=${i.run.id}`}><Maximize2 size={14} aria-hidden />See the whole attack</Link>}<button className="btn ghost sm" onClick={() => { scene.recentre(); setPicked(""); }}><Crosshair size={14} aria-hidden />Reset view</button></div>
    <div className="underscene panel stack s"><Phases beats={beats} p={p} over={over} /><Reel beats={beats} p={p} scene={scene} what="this incident" /></div></section>;
}
