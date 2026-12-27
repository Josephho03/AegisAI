import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, MonitorCheck } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, post } from "../api/client";
import type { Me } from "../api/types";
import { useLab, useMe } from "../app/session";
import { Empty, useToast } from "./ui";

function useSwitch() {
  const client = useQueryClient(), go = useNavigate(), toast = useToast(), me = useMe();
  return useMutation({
    mutationFn: async ({ lab, to }: { lab: boolean; to: string }) => {
      const target = me.workspaces.find((w) => w.is_lab === lab);
      if (!target) throw new Error("Your account has no access to that side.");
      if (target.id === me.workspace.id) return go(to);
      await post("/me/workspace", { workspace_id: target.id });
      const next = await api<Me>("/me");
      go(to); // together with the line below, so the old page is never drawn with the new side's data
      client.setQueryData(["me"], next); // the gate drops the other side's data and remounts
    },
    onError: (e: Error) => toast(e.message, true),
  });
}

export function Spaces() {
  const lab = useLab(), change = useSwitch();
  return <div className={`spaces ${lab ? "" : "live"}`} role="group" aria-label="Workspace" data-tour="spaces"><button aria-pressed={lab} title="Practice lab" disabled={change.isPending} onClick={() => change.mutate({ lab: true, to: "/overview" })}><FlaskConical size={15} aria-hidden /><span>Practice</span></button><button aria-pressed={!lab} title="My systems" disabled={change.isPending} onClick={() => change.mutate({ lab: false, to: "/systems" })}><MonitorCheck size={15} aria-hidden /><span>My systems</span></button></div>;
}

export function SwitchSpace({ to, children }: { to: "lab" | "live"; children: ReactNode }) {
  const change = useSwitch();
  return <Empty title={to === "lab" ? "This belongs to the practice lab" : "This belongs to My systems"}><p>{children}</p><button className="btn primary" style={{ marginTop: 14 }} disabled={change.isPending} onClick={() => change.mutate({ lab: to === "lab", to: to === "lab" ? "/lab" : "/systems" })}>{to === "lab" ? "Go to the practice lab" : "Go to My systems"}</button></Empty>;
}

/** Where to go when a list is still empty. */
export function StartHere() {
  return useLab() ? <>Run a safe scenario on the <Link to="/lab">attack range</Link>.</> : <>AegisAI is watching what you connected under <Link to="/systems">My systems</Link>.</>;
}
