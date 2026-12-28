import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Scenarios } from "../api/types";
import { useLab } from "../app/session";
import { SwitchSpace } from "../components/Spaces";
import { Load, PageHead, Tabs } from "../components/ui";
import { Build } from "../range/Build";
import { Hijack } from "../range/Hijack";
import { Library } from "../range/Library";
import { Mystery } from "../range/Mystery";

const VIEWS = [{ id: "range", label: "Attack library" }, { id: "build", label: "Build your own" }, { id: "mystery", label: "Solve a mystery" }, { id: "hijack", label: "Hijack the AI" }];

export function Lab() {
  const [p, setP] = useSearchParams(), view = VIEWS.find((v) => v.id === p.get("view"))?.id ?? "range", lab = useLab();
  const q = useQuery({ queryKey: ["lab"], queryFn: () => api<Scenarios>("/lab/scenarios"), refetchInterval: 10_000, enabled: lab });
  if (!lab) return <><PageHead title="Attack range" /><div className="card"><SwitchSpace to="lab">Staged attacks only ever run against the pretend company.</SwitchSpace></div></>;
  const tabs = <Tabs tabs={VIEWS} value={view} onChange={(v) => setP(v === "range" ? {} : { view: v })} />;
  if (view === "hijack") return <><PageHead title="Attack range">Write the message that makes the AI misbehave, and watch three separate layers read it.</PageHead>{tabs}<Hijack /></>;
  if (view === "mystery") return <><PageHead title="Attack range">Something happened at the pretend company, and no detector will say what. Read the log and work it out.</PageHead>{tabs}<Mystery /></>;
  return <Load q={q} height={700}>{(d) => (view === "build" ? <Build d={d} tabs={tabs} /> : <Library d={d} tabs={tabs} />)}</Load>;
}
