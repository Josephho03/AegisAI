import { useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import type { Activity, Me } from "../api/types";

const MeContext = createContext<Me | null>(null);
export const MeProvider = MeContext.Provider;
export function useMe(): Me {
  const me = useContext(MeContext);
  if (!me) throw new Error("useMe needs a signed-in session");
  return me;
}
export const useLab = () => useMe().workspace.is_lab;
export const GuideContext = createContext<() => void>(() => {});
export const useGuide = () => useContext(GuideContext);
export const useCan = (permission: string) => useMe().permissions.includes(permission);

type Live = { state: "connecting" | "live" | "offline"; last: Activity | null };
const LiveContext = createContext<Live>({ state: "connecting", last: null });
export const useLive = () => useContext(LiveContext);

/** One SSE connection. The browser resumes from the last event id; every event refreshes server data. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [live, setLive] = useState<Live>({ state: "connecting", last: null });
  useEffect(() => {
    const source = new EventSource("/api/v1/activity/stream");
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = () => { clearTimeout(timer); timer = setTimeout(() => void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "me" }), 200); };
    source.addEventListener("ready", () => { setLive((l) => ({ ...l, state: "live" })); refresh(); });
    source.addEventListener("activity", (e) => { setLive({ state: "live", last: JSON.parse((e as MessageEvent<string>).data) as Activity }); refresh(); });
    source.onerror = () => setLive((l) => ({ ...l, state: "offline" }));
    return () => { clearTimeout(timer); source.close(); };
  }, [client]);
  return <LiveContext.Provider value={live}>{children}</LiveContext.Provider>;
}
