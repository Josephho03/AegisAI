import { useEffect, useMemo } from "react";
import type { Scene } from "./engine";
import { usePlayback } from "./playback";
import { play } from "./sound";
import { type Beat, scene as sceneAt } from "./story";

/** Plays a story on the picture: every step moves something, and stopping anywhere shows how things stood then. */
export function useStory(scene: Scene, id: string, beats: Beat[], fresh: boolean, waiting = false) {
  const pb = usePlayback(id, beats, fresh, (b) => {
    if (b.node && b.act === "event") { scene.event(b.node, !!b.hostile, !!b.refused); play(b.hostile ? "hostile" : "event"); }
    if (b.act === "change" && b.node) { scene.event(b.node, true, false); play("hostile"); }
    if (b.act === "scan") { scene.scan(); play("detect"); }
    if (b.act === "refuse") { scene.refuse(b.node ?? scene.sites[0]?.id ?? ""); play("refuse"); }
    if (b.act === "repair") { b.nodes?.forEach((n) => scene.repair(n)); play("repair"); }
    if (b.act === "prove") { b.nodes?.forEach((n) => scene.prove(n)); if (b.status === "RESOLVED") play("proven"); }
  });
  const now = useMemo(() => sceneAt(beats, pb.at), [beats, pb.at]), current = beats[pb.at - 1], attacking = waiting || (pb.playing && now.phase === "attack"), on = current?.node;
  useEffect(() => { for (const s of scene.sites) scene.look(s.id, now.looks[s.id] ?? "calm"); }, [scene, now]);
  useEffect(() => { scene.attack(attacking); scene.focus(waiting ? "intruder" : attacking ? on ?? "intruder" : null); }, [scene, attacking, waiting, on]);
  return { ...pb, now, current, attacking, ended: pb.at >= beats.length && !waiting };
}
