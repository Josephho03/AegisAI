import { Pause, Play } from "lucide-react";
import { Segmented } from "../components/ui";
import type { Scene } from "./engine";
import { type Beat, PHASES } from "./story";
import type { useStory } from "./useStory";

type Playing = ReturnType<typeof useStory>;
/** The stages of defense, and where we are in them. */
export function Phases({ beats, p, over }: { beats: Beat[]; p: Playing; over: boolean }) {
  const at = PHASES.findIndex((x) => x.id === p.now.phase);
  return <ol className="phases" aria-label="Stages">{PHASES.map((x, i) => <li key={x.id} className={i === at && !over ? "now" : (over || i < at) && beats.some((b) => b.phase === x.id) ? "done" : ""} aria-current={i === at ? "step" : undefined}>{x.label}</li>)}</ol>;
}
/** Play, drag to any moment, and speed. */
export function Reel({ beats, p, scene, what = "the attack" }: { beats: Beat[]; p: Playing; scene: Scene; what?: string }) {
  return <div className="row reel"><button className="btn icon sm" aria-label={p.playing ? "Pause" : p.at >= beats.length ? `Replay ${what}` : "Continue"} disabled={!beats.length} onClick={() => { if (p.at >= beats.length) scene.clear(); p.toggle(); }}>{p.playing ? <Pause size={15} /> : <Play size={15} />}</button>
    <div className="scrub"><div aria-hidden>{beats.map((b, i) => <i key={b.key} className={`${b.tone} ${i < p.at ? "on" : ""}`} />)}</div><input type="range" min={0} max={beats.length} value={p.at} disabled={!beats.length} aria-label="Position in the recording" aria-valuetext={p.current ? `${p.current.tag.toLowerCase()}: ${p.current.text}` : "Start"} onChange={(e) => p.seek(Number(e.target.value))} /></div>
    <Segmented label="Speed" value={p.speed} onChange={p.setSpeed} options={[{ id: "1", label: "1×" }, { id: "2", label: "2×" }, { id: "4", label: "4×" }]} /></div>;
}
