import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { GitBranch, Monitor, Plus, RefreshCw } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, post, query } from "../api/client";
import type { Computer, HostFile, Inventory, Repository, Systems as Data } from "../api/types";
import { useCan, useLab } from "../app/session";
import { useAct } from "../components/ActionCard";
import { Chip, Empty, Load, Modal, Notice, PageHead, Pager, ReasonModal, Segmented } from "../components/ui";
import { Cmd } from "../components/Cmd";
import { FirstSteps, hidden } from "../components/FirstSteps";
import { Fleet } from "../range/Fleet";
import { SwitchSpace } from "../components/Spaces";
import { age, dateTime, plural, short } from "../utils/format";

type Code = { id: string; code: string; code_minutes: number };
function Connect({ existing, onClose }: { existing?: Computer; onClose: () => void }) {
  const [name, setName] = useState(existing?.name ?? ""), [made, setMade] = useState<Code>(), [windows, setWindows] = useState(navigator.userAgent.includes("Windows") ? "windows" : "other"), [folder, setFolder] = useState(""), [restore, setRestore] = useState(true);
  const act = useAct(), all = useQuery({ queryKey: ["systems"], queryFn: () => api<Data>("/systems"), refetchInterval: 2000, enabled: !!made });
  const now = all.data?.computers.find((c) => c.id === made?.id), python = windows === "windows" ? "python" : "python3";
  const path = folder.trim() || (windows === "windows" ? "C:\\Users\\you\\Documents\\important" : "/home/you/important");
  const connected = now?.state === "online";
  return <Modal title={existing ? `Connect ${existing.name} again` : "Connect a computer"} onClose={onClose}>
    {!made ? <form style={{ padding: 0 }} onSubmit={(e) => { e.preventDefault(); act.mutate(async () => setMade(existing ? { id: existing.id, ...(await post<Omit<Code, "id">>(`/computers/${existing.id}/code`)) } : await post<Code>("/computers", { name }))); }}>
      <p className="muted">A small program called the sensor runs on that computer. It reports sign-ins and the fingerprints of files in the folders you choose. File contents never leave the computer.</p>
      {!existing && <label className="field"><span>Name</span><input className="input" autoFocus required maxLength={80} placeholder="My laptop" value={name} onChange={(e) => setName(e.target.value)} /></label>}
      <Notice tone="warn">Only connect computers that you own or have permission to watch.</Notice>
      <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" disabled={act.isPending || !name.trim()}>Create the command</button></div></form>
      : connected ? <div className="stack"><Notice tone="good"><b>Connected.</b> {now.name} is reporting. {plural(now.counts.files, "file")} seen so far.</Notice><p>Next, approve the files it found. The page behind this window shows each step, one at a time.</p><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" onClick={onClose}>Continue</button></div></div>
      : <><Segmented label="Operating system" value={windows} onChange={setWindows} options={[{ id: "windows", label: "Windows" }, { id: "other", label: "Mac or Linux" }]} />
        <label className="field"><span>Folder to protect</span><input className="input mono" value={folder} placeholder={path} onChange={(e) => setFolder(e.target.value)} /></label>
        <label className="check"><input type="checkbox" checked={restore} onChange={(e) => setRestore(e.target.checked)} /><span>Let approved repairs put files back<br /><span className="small muted">Without this it only watches.</span></span></label>
        <p>Open a terminal in your AegisAI folder and run this:</p>
        <Cmd text={`${python} sensor/aegis_sensor.py --server ${location.origin} --enroll ${made.code} --watch "${path}"${restore ? " --allow-restore" : ""}`} />
        <p className="small muted">The code works once, within {made.code_minutes} minutes. {windows === "windows" ? "Leave the window open for now. Later steps let it see sign-ins and start by itself." : "To see sign-ins on Linux, put sudo in front. Leave the window open for now. A later step makes it start by itself."}</p>
        <p className="row muted" role="status"><span className="livedot on" style={{ color: "var(--accent)" }} />Waiting for the computer</p></>}</Modal>;
}

const STATE = { new: ["warn", "Not approved yet"], changed: ["bad", "Changed"], deleted: ["bad", "Deleted"], approved: ["good", "As approved"] } as const;
function Files({ computer, onClose }: { computer: Computer; onClose: () => void }) {
  const [show, setShow] = useState<"" | "changed" | "new">(computer.counts.changed ? "changed" : computer.counts.new ? "new" : ""), [page, setPage] = useState(1), [text, setText] = useState(""), [saving, setSaving] = useState<HostFile[]>();
  const can = useCan("respond"), act = useAct("Approved. Changes to these files are now reported.");
  const q = useQuery({ queryKey: ["files", computer.id, show, page, text], queryFn: () => api<{ items: HostFile[]; total: number }>(`/computers/${computer.id}/files${query({ show, page, q: text })}`), placeholderData: keepPreviousData, refetchInterval: 5000 });
  if (saving) return <ReasonModal title={`Approve ${plural(saving.length, "file")}`} confirm="Approve" initial="This is how it should be" busy={act.isPending} onClose={() => setSaving(undefined)} onSubmit={(reason) => act.mutate(() => post(`/computers/${computer.id}/approve`, { reason, files: Object.fromEntries(saving.map((f) => [f.id, f.live_hash])) }), { onSettled: () => setSaving(undefined) })}><p>What is on the computer now becomes the approved version. Do this only if you know these files are good.</p></ReasonModal>;
  const waiting = q.data?.items.filter((f) => f.state !== "approved") ?? [];
  return <Modal title={`Files on ${computer.name}`} onClose={onClose}>
    <div className="row"><Segmented label="Show" value={show} onChange={(v) => { setShow(v); setPage(1); }} options={[{ id: "", label: `All (${computer.counts.files})` }, { id: "changed", label: `Changed (${computer.counts.changed})` }, { id: "new", label: `Not approved (${computer.counts.new})` }]} /><input className="input" style={{ width: 180 }} aria-label="Filter by path" placeholder="Filter by path" value={text} onChange={(e) => { setText(e.target.value); setPage(1); }} /></div>
    <Load q={q}>{(d) => d.items.length ? <><ul className="stack s">{d.items.map((f) => <li key={f.id} className="row between" style={{ flexWrap: "nowrap" }}><span className="break"><span className="mono">{f.path}</span><br /><span className="small faint">{f.version ? `Version ${f.version}, approved by ${f.approved_by}` : `Fingerprint ${short(f.live_hash)}`}</span></span><Chip tone={STATE[f.state][0]}>{STATE[f.state][1]}</Chip></li>)}</ul><Pager page={page} size={25} total={d.total} onPage={setPage} /></> : <Empty title="No files here" />}</Load>
    {can && waiting.length > 0 && <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn primary" onClick={() => setSaving(waiting)}>Approve these {waiting.length}</button></div>}</Modal>;
}

const PARTS = { account: ["Accounts", "Who can sign in on this computer"], port: ["Open ports", "Programs that accept connections"], startup: ["Startup items", "What starts by itself"] } as const;
function InventoryView({ computer, onClose }: { computer: Computer; onClose: () => void }) {
  const q = useQuery({ queryKey: ["inventory", computer.id], queryFn: () => api<Inventory>(`/computers/${computer.id}/inventory`), refetchInterval: 10_000 }), can = useCan("respond"), act = useAct("Approved. Anything new is now reported."), [saving, setSaving] = useState(false);
  if (saving) return <ReasonModal title={`Approve what runs on ${computer.name}`} confirm="Approve" initial="I know all of these" busy={act.isPending} onClose={() => setSaving(false)} onSubmit={(reason) => act.mutate(() => post(`/computers/${computer.id}/inventory/approve`, { reason }), { onSettled: () => setSaving(false) })}><p>The accounts, open ports and startup items there now become the approved list. An incident opens when something new appears.</p></ReasonModal>;
  return <Modal title={`What runs on ${computer.name}`} wide onClose={onClose}><Load q={q}>{(d) => <>{!d.reported_at && <Empty title="Nothing reported yet">The sensor sends this list about once a minute. An older sensor does not send it: update your AegisAI folder and start the sensor again.</Empty>}<div className="grid">{(Object.keys(PARTS) as (keyof typeof PARTS)[]).map((k) => <section key={k} className="c4 stack s"><h3>{PARTS[k][0]} <span className="faint">{d.items[k].length}</span></h3><p className="small muted">{d.unread.includes(k) ? "The sensor could not read these. It may need administrator rights." : PARTS[k][1]}</p><ul className="invlist mono small">{d.items[k].map((i) => <li key={i.name} className={i.new ? "new" : ""}><span className="break">{i.name}</span>{i.new && <b>New</b>}</li>)}</ul></section>)}</div>
    {d.reported_at && <div className="row between"><span className="small faint">Reported {age(d.reported_at)} ago</span>{can && (!d.approved || d.new > 0) && <button className="btn primary" onClick={() => setSaving(true)}>{d.approved ? `Approve ${d.new} new` : "Approve this list"}</button>}</div>}</>}</Load></Modal>;
}

/** Why it is quiet: someone stopped it, or it went silent without a word. The second one deserves a look. */
function Quiet({ c }: { c: Computer }) {
  if (c.state !== "offline") return null;
  if (c.stopped_at) return <Notice>Somebody stopped the sensor {age(c.stopped_at)} ago. Start it again on that computer to keep watching.</Notice>;
  return c.silent_since ? <Notice tone="warn"><b>It went silent {age(c.silent_since)} ago</b> without saying goodbye. The computer may be off, asleep or offline. An attacker could also have stopped the sensor.</Notice> : null;
}

const LAMP = { online: ["var(--success)", "Reporting"], offline: ["var(--text-3)", "Not reporting"], waiting: ["var(--accent)", "Waiting to connect"], revoked: ["var(--critical)", "Disconnected"] } as const;
function ComputerCard({ c }: { c: Computer }) {
  const [open, setOpen] = useState<"" | "files" | "running" | "approve" | "again" | "leave">(""), can = useCan("respond"), act = useAct();
  const [color, word] = LAMP[c.state];
  return <article className="card stack" aria-label={c.name} id={c.asset_id}><div className="row between start"><div className="row" style={{ flexWrap: "nowrap" }}><Monitor size={24} color="var(--accent)" aria-hidden /><div><h2><Link to={`/assets/${c.asset_id}`} style={{ color: "inherit" }}>{c.name}</Link></h2><span className="small faint">{c.platform || "Not connected yet"}</span></div></div><span className="row tight small"><span className={`livedot ${c.state === "online" ? "on" : ""}`} style={{ color }} />{word}{c.state === "offline" && c.last_seen && ` for ${age(c.last_seen)}`}</span></div>
    {c.state !== "waiting" && <dl className="meta"><dt>Files</dt><dd>{c.counts.approved} as approved{c.counts.changed > 0 && <b className="no">, {c.counts.changed} changed</b>}{c.counts.new > 0 && `, ${c.counts.new} not approved yet`}</dd><dt>Folders</dt><dd className="mono">{c.folders.join(", ") || "None"}</dd><dt>Running</dt><dd>{!c.inventory.reported_at ? "Not reported yet" : !c.inventory.approved ? "Not approved yet" : c.inventory.new ? <b className="no">{c.inventory.new} new since you approved</b> : "Nothing new"}</dd><dt>Sign-ins</dt><dd>{c.sources.error ? <span className="no">{c.sources.error}</span> : c.sources.signins || "None"}</dd><dt>Repairs</dt><dd>{c.allow_restore ? "Allowed, after your approval" : "Off. It only watches."}</dd><dt>Starts by itself</dt><dd>{c.autostart ? "Yes, with the computer" : "No, only while its window is open"}</dd></dl>}<Quiet c={c} />
    {c.update && c.state !== "revoked" && <Notice tone="warn"><b>A newer sensor is ready.</b> This computer runs version {c.version}, and {c.update} came with your update of AegisAI. Get the new AegisAI files there too, then {c.autostart ? "restart that computer" : "stop the sensor and start it again"}.</Notice>}
    {c.counts.new > 0 && c.counts.approved === 0 && c.counts.changed === 0 && <Notice tone="warn"><b>One more step.</b> Tell AegisAI that what it found ({plural(c.counts.new, "file")}) is good. Until then it cannot tell a bad change from a normal one.</Notice>}
    <div className="row">{c.counts.new > 0 && c.counts.approved === 0 && c.counts.changed === 0 && can && <button className="btn primary" onClick={() => setOpen("approve")}>Approve all files</button>}{c.counts.files > 0 && <button className="btn" onClick={() => setOpen("files")}>See files</button>}{c.state !== "waiting" && <button className="btn" onClick={() => setOpen("running")}>See what runs</button>}{can && c.state !== "online" && <button className="btn" onClick={() => setOpen("again")}>{c.state === "waiting" ? "Get the command" : "Connect again"}</button>}{can && c.state !== "revoked" && c.state !== "waiting" && <button className="btn ghost" onClick={() => setOpen("leave")}>Disconnect</button>}</div>
    {open === "running" && <InventoryView computer={c} onClose={() => setOpen("")} />}{open === "files" && <Files computer={c} onClose={() => setOpen("")} />}{open === "again" && <Connect existing={c} onClose={() => setOpen("")} />}
    {open === "approve" && <ReasonModal title={`Approve all ${c.counts.new} files`} confirm="Approve" initial="First approval of this folder" busy={act.isPending} onClose={() => setOpen("")} onSubmit={(reason) => act.mutate(() => post(`/computers/${c.id}/approve`, { reason }), { onSettled: () => setOpen("") })}><p>Use <button className="cite" onClick={() => setOpen("files")}>See files</button> first if you are not sure what is in there. What is there now becomes the version AegisAI protects.</p></ReasonModal>}
    {open === "leave" && <Modal title={`Disconnect ${c.name}`} onClose={() => setOpen("")}><p>AegisAI stops accepting reports from this computer at once. Its history is kept, and you can connect it again later.</p><div className="row" style={{ justifyContent: "flex-end" }}><button className="btn ghost" onClick={() => setOpen("")}>Cancel</button><button className="btn danger" onClick={() => act.mutate(() => post(`/computers/${c.id}/disconnect`), { onSettled: () => setOpen("") })}>Disconnect</button></div></Modal>}</article>;
}

function RepoCard({ r }: { r: Repository }) {
  const can = useCan("respond"), act = useAct(), [saving, setSaving] = useState(false);
  return <article className="card stack" aria-label={r.name} id={r.asset_id}><div className="row between start"><div className="row" style={{ flexWrap: "nowrap" }}><GitBranch size={24} color="var(--accent)" aria-hidden /><div><h2><Link to={`/assets/${r.asset_id}`} style={{ color: "inherit" }}>{r.name}</Link></h2><span className="small faint">{r.checked_at ? `Read from GitHub ${dateTime(r.checked_at)}` : "Not read yet"}</span></div></div><Chip tone={r.drift.length ? "bad" : r.approved ? "good" : "warn"}>{r.drift.length ? "Changed" : r.approved ? "As approved" : "Not approved yet"}</Chip></div>
    {r.error && <Notice tone="bad">{r.error}</Notice>}
    <ul className="stack s">{r.findings.map((f) => <li key={f.key} className="row between"><span className={f.state === "unknown" ? "faint" : ""}>{f.label}</span><Chip tone={f.state === "good" ? "good" : f.state === "advice" ? "warn" : ""}>{f.value}</Chip></li>)}</ul>
    {can && <div className="row">{(!r.approved || r.drift.length > 0) && <button className="btn primary" onClick={() => setSaving(true)}>Approve these settings</button>}<button className="btn" disabled={act.isPending} onClick={() => act.mutate(() => post(`/repositories/${r.asset_id}/check`))}><RefreshCw size={15} aria-hidden />Check now</button></div>}
    {saving && <ReasonModal title={`Approve the settings of ${r.name}`} confirm="Approve" initial="These are the settings I want" busy={act.isPending} onClose={() => setSaving(false)} onSubmit={(reason) => act.mutate(() => post(`/repositories/${r.asset_id}/approve`, { reason }), { onSettled: () => setSaving(false) })}><p>AegisAI opens an incident when GitHub later reports something different. Yellow items are advice you may want to fix on GitHub first.</p></ReasonModal>}</article>;
}

export function Systems() {
  const lab = useLab(), can = useCan("respond"), [adding, setAdding] = useState(false), [old, setOld] = useState(false), [bare, setBare] = useState(hidden), [repo, setRepo] = useState(""), act = useAct("Now watching that repository.");
  const q = useQuery({ queryKey: ["systems"], queryFn: () => api<Data>("/systems"), refetchInterval: 10_000, enabled: !lab });
  if (lab) return <><PageHead title="My systems" /><div className="card"><SwitchSpace to="live">Real computers and repositories are kept apart from the practice lab.</SwitchSpace></div></>;
  return <><PageHead title="My systems" actions={can && <button className="btn primary" onClick={() => setAdding(true)}><Plus size={16} aria-hidden />Connect a computer</button>}>Real computers and repositories. Everything here is recorded data, not a simulation.</PageHead>
    <Load q={q} height={420}>{(d) => { const live = d.computers.filter((c) => c.state !== "revoked"), gone = d.computers.filter((c) => c.state === "revoked"); return <div className="stack l">
      {(live.length > 0 || d.repositories.length > 0) && <Fleet d={d} />}
      {live.length ? <>{live.filter((c) => can && !bare.includes(c.id)).map((c) => <div key={c.id} className="grid"><div className="c7"><FirstSteps c={c} onHide={() => setBare([...bare, c.id])} /></div><div className="c5"><ComputerCard c={c} /></div></div>)}
        {live.some((c) => !can || bare.includes(c.id)) && <div className="grid">{live.filter((c) => !can || bare.includes(c.id)).map((c) => <div key={c.id} className="c6"><ComputerCard c={c} /></div>)}</div>}</> : <section className="card"><ol className="nums" style={{ maxWidth: 640 }}>
        <li><div><h2>Connect a computer</h2><p className="muted">Give it a name and AegisAI writes the one command you need to run there.</p></div></li><li><div><h2>Approve its files</h2><p className="muted">You confirm what good looks like. AegisAI never assumes it.</p></div></li><li><div><h2>Leave it running</h2><p className="muted">It reports password guessing, sign-ins after repeated failures, and any change to an approved file.</p></div></li></ol>{can && <button className="btn primary" style={{ marginTop: 20 }} onClick={() => setAdding(true)}>Connect a computer</button>}</section>}
      {gone.length > 0 && <section className="stack"><div><button className="btn ghost sm" aria-expanded={old} onClick={() => setOld(!old)}>{old ? "Hide" : "Show"} {plural(gone.length, "disconnected computer")}</button></div>{old && <div className="grid">{gone.map((c) => <div key={c.id} className="c6"><ComputerCard c={c} /></div>)}</div>}</section>}
      <section className="stack"><div className="row between"><div><h2>GitHub repositories</h2><p className="muted">Read-only. AegisAI checks the settings that protect your code and tells you if one changes.</p></div>{can && <form className="row tight" onSubmit={(e) => { e.preventDefault(); act.mutate(() => post("/repositories", { repo }), { onSuccess: () => setRepo("") }); }}><input className="input" style={{ width: 230 }} aria-label="Repository" placeholder="owner/name" value={repo} onChange={(e) => setRepo(e.target.value)} /><button className="btn" disabled={repo.trim().length < 3 || act.isPending}>{act.isPending ? "Reading…" : "Watch"}</button></form>}</div>
        {d.repositories.length > 0 && <div className="grid">{d.repositories.map((r) => <div key={r.asset_id} className="c6"><RepoCard r={r} /></div>)}</div>}{!d.github_token && <p className="small faint">Without a GitHub token only public settings can be read. Add AEGIS_GITHUB_TOKEN to .env to see more.</p>}</section></div>; }}</Load>
    {adding && <Connect onClose={() => setAdding(false)} />}</>;
}
