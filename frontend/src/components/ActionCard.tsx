import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { post } from "../api/client";
import type { Action } from "../api/types";
import { useCan, useMe } from "../app/session";
import { dateTime, duration, short } from "../utils/format";
import { Checks, Diff, Modal, Notice, ReasonModal, Status, useToast } from "./ui";

export function useAct(success?: string) {
  const client = useQueryClient(), toast = useToast();
  return useMutation({
    mutationFn: (run: () => Promise<unknown>) => run(),
    onSuccess: () => { if (success) toast(success); },
    onError: (e: Error) => toast(e.message, true),
    onSettled: () => client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "me" }),
  });
}

export function Approve({ action, onClose }: { action: Action; onClose: () => void }) {
  const [reason, setReason] = useState(""), [run, setRun] = useState(true);
  const last = action.approvals_needed - action.approved_by.length <= 1, act = useAct(!last ? "Your approval is saved. Another person must approve before it can run." : run ? "Approved. The worker is running it now." : "Approved. It has not run yet.");
  const ok = reason.trim().length >= 3;
  return <Modal title={`Approve: ${action.title}`} onClose={onClose}>
    <p>{action.preview.effect}</p>
    <dl className="meta"><dt>Target</dt><dd className="mono">{action.preview.label ?? action.target}</dd>{Object.entries(action.params).map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt>{k}</dt><dd className="mono">{v}</dd></div>)}<dt>Action hash</dt><dd className="mono">{short(action.action_hash)}</dd></dl>
    <Diff lines={action.preview.diff ?? []} />
    <p className="small muted">Your approval covers only this action, target and state. If any of them changes first, it will not run.</p>
    <label className="field"><span>Reason (saved in the audit log)</span><textarea className="input" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></label>
    {last ? <label className="check"><input type="checkbox" checked={run} onChange={(e) => setRun(e.target.checked)} /><span>Run it right after approval</span></label> : <Notice tone="warn">This action needs {action.approvals_needed} different people. It will not run until someone else approves it too.</Notice>}
    <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!ok || act.isPending} title={ok ? undefined : "Write a short reason first"} onClick={() => act.mutate(async () => {
      await post(`/actions/${action.id}/approve`, { action_hash: action.action_hash, reason: reason.trim() });
      if (run && last) await post(`/actions/${action.id}/execute`);
    }, { onSettled: onClose })}>{act.isPending ? "Approving…" : run && last ? "Approve and run" : "Approve"}</button></div></Modal>;
}

/** Its approve button could only fail, so an expired plan offers the one step that helps instead. */
export function ExpiredPlan({ incident }: { incident: string }) {
  const can = useCan("investigate"), act = useAct("Fresh plan ready. Review it, then approve.");
  return <Notice tone="warn"><b>This plan expired.</b> A plan is valid for a short time only, and a new policy or an update ends it too, because things may have changed since it was made. A fresh one uses the runbook's standard steps and checks the system again.<div style={{ marginTop: 10 }}><button className="btn primary sm" disabled={!can || act.isPending} title={can ? undefined : "Needs the analyst or responder role"} onClick={() => act.mutate(() => post(`/incidents/${incident}/plans`, { source: "runbook" }))}>{act.isPending ? "Making a plan…" : "Make a fresh plan"}</button></div></Notice>;
}

export function ActionCard({ action, incidentStatus, planOpen }: { action: Action; incidentStatus: string; planOpen: boolean }) {
  const can = useCan("respond");
  const [dialog, setDialog] = useState<"" | "approve" | "reject" | "rollback">("");
  const reject = useAct("Rejected. Nothing was changed."), run = useAct("The worker is running it now."), back = useAct("Rollback started."), recheck = useAct();
  const toast = useToast();
  const me = useMe();
  const waiting = planOpen && incidentStatus === "AWAITING_APPROVAL";
  const exec = action.execution;
  const mine = action.status === "PROPOSED" && action.approved_by.includes(me.email);
  const why = mine && can ? "You approved this. Someone else must approve it too." : !can ? "Your role can view actions but not decide on them." : !waiting && action.status === "PROPOSED" && planOpen ? "Wait for the current step to finish." : "";
  return <article className="card stack" aria-label={action.title}>
    <div className="row between start"><div><h3>{action.title}</h3><p className="muted small">On <span className="mono break">{action.preview.label ?? action.target}</span>{action.params.account_id && <> for <span className="mono">{action.params.account_id}</span></>}, proposed by {action.proposed_by}</p></div><Status value={action.status} /></div>
    {action.status === "DENIED" && action.decision && <Notice tone="bad"><b>Denied: {action.decision.code}</b><br />{action.decision.reason}{action.rationale && <><br /><span className="small break">{action.rationale}</span></>}</Notice>}
    {action.preview.diff && !exec && action.status !== "EXPIRED" && <><p>{action.preview.effect}</p><Diff lines={action.preview.diff} /><details><summary>Preconditions, checks and rollback</summary><dl className="meta" style={{ marginTop: 10 }}><dt>Before running</dt><dd>{action.preview.preconditions?.join(". ")}</dd><dt>Afterwards</dt><dd>{action.preview.checks?.join(". ")}</dd><dt>If checks fail</dt><dd>{action.preview.rollback}</dd></dl></details></>}
    {action.approval && <p className="small muted">{action.approval.decision === "approve" ? "Approved" : "Rejected"} by {action.approval.decision === "approve" && action.approved_by.length > 1 ? action.approved_by.join(" and ") : action.approval.actor} at {dateTime(action.approval.created_at)}: “{action.approval.reason}”</p>}
    {action.approvals_needed > 1 && action.status === "PROPOSED" && planOpen && <Notice tone="warn"><b>This needs {action.approvals_needed} different people.</b> {action.approved_by.length ? `Approved so far by ${action.approved_by.join(", ")}.` : "Nobody has approved it yet."}</Notice>}
    {action.status === "BLOCKED" && <Notice tone="bad">This was approved, but a condition changed before it ran, so it was blocked. Make a new plan and review it.</Notice>}
    {exec && <dl className="meta"><dt>Execution</dt><dd>{exec.status.toLowerCase()}{exec.duration_ms !== null && ` in ${duration(exec.duration_ms / 1000)}`}{exec.attempt > 1 && `, attempt ${exec.attempt}`}{exec.error && `: ${exec.error}`}</dd><dt>State before</dt><dd className="mono">{short(exec.pre_state_hash)}</dd><dt>State after</dt><dd className="mono">{short(exec.post_state_hash)}</dd></dl>}
    {action.checks.length > 0 && <div className="stack s"><h3>Independent checks</h3><Checks items={action.checks} /></div>}
    {(action.status === "PROPOSED" || action.status === "APPROVED") && planOpen && <div className="row no-print">
      {action.status === "PROPOSED" ? <><button className="btn primary" disabled={!can || !waiting || mine} onClick={() => setDialog("approve")}>Review and approve</button><button className="btn" disabled={!can || !waiting} onClick={() => setDialog("reject")}>Reject</button></>
        : <button className="btn primary" disabled={!can || !waiting || run.isPending} onClick={() => run.mutate(() => post(`/actions/${action.id}/execute`))}>Run approved action</button>}{why && <span className="small faint">{why}</span>}</div>}
    {action.status === "VERIFY_FAILED" && incidentStatus === "ROLLBACK_PENDING" && <Notice tone="bad"><b>The change ran, but it did not fix the problem.</b><br />The incident stays unresolved. Restore the snapshot taken before the change, then plan again.<div style={{ marginTop: 10 }}><button className="btn danger" disabled={!can} onClick={() => setDialog("rollback")}>Review rollback</button></div></Notice>}
    {action.status === "VERIFIED" && can && exec && <div className="no-print"><button className="btn sm" disabled={recheck.isPending} onClick={() => recheck.mutate(async () => { const r = await post<{ passed: boolean }>(`/executions/${exec.id}/verify`); toast(r.passed ? "Checked again just now: still passing." : "Checked again: at least one check fails now.", !r.passed); })}>{recheck.isPending ? "Checking…" : "Check again now"}</button></div>}
    {dialog === "approve" && <Approve action={action} onClose={() => setDialog("")} />}
    {dialog === "reject" && <ReasonModal title={`Reject: ${action.title}`} confirm="Reject action" danger busy={reject.isPending} onClose={() => setDialog("")} onSubmit={(reason) => reject.mutate(() => post(`/actions/${action.id}/reject`, { action_hash: action.action_hash, reason }), { onSettled: () => setDialog("") })}><p className="muted">Nothing will be changed. The incident stays open.</p></ReasonModal>}
    {dialog === "rollback" && exec && <ReasonModal title="Restore the snapshot" confirm="Roll back" danger initial="Verification failed after the restore" busy={back.isPending} onClose={() => setDialog("")} onSubmit={(reason) => back.mutate(() => post(`/executions/${exec.id}/rollback`, { reason }), { onSettled: () => setDialog("") })}><p>The target returns to state <span className="mono">{short(exec.pre_state_hash)}</span>, captured just before the change. That state still contains the original problem.</p></ReasonModal>}
  </article>;
}
