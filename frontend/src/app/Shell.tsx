import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BookOpen, ChartNoAxesCombined, FileText, FlaskConical, LayoutDashboard, ListTree, LogOut, Menu, MessagesSquare, PanelLeft, Scale, ScrollText, Search, Server, Settings, ShieldAlert, SquareCheckBig, Waypoints } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { post } from "../api/client";
import { Chip } from "../components/ui";
import { sentence } from "../utils/format";
import { useLive, useMe } from "./session";

const NAV = [
  { group: "Operations", items: [["/overview", "Overview", LayoutDashboard], ["/incidents", "Incidents", ShieldAlert], ["/assets", "Assets", Server]] },
  { group: "Intelligence", items: [["/analyst", "AI analyst", MessagesSquare], ["/relationships", "Relationships", Waypoints], ["/evaluation", "Evaluation", ChartNoAxesCombined]] },
  { group: "Control", items: [["/response", "Response", SquareCheckBig], ["/playbooks", "Playbooks", BookOpen], ["/policies", "Policies", Scale], ["/lab", "Defense lab", FlaskConical]] },
  { group: "Administration", items: [["/reports", "Reports", FileText], ["/audit", "Audit", ScrollText], ["/settings", "Settings", Settings]] },
] as const;

export function Shell() {
  const me = useMe(), live = useLive(), go = useNavigate(), client = useQueryClient(), { pathname } = useLocation();
  const [rail, setRail] = useState(() => localStorage.getItem("aegis-rail") === "1");
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  useEffect(() => { setOpen(false); window.scrollTo(0, 0); }, [pathname]);
  useEffect(() => { localStorage.setItem("aegis-rail", rail ? "1" : "0"); }, [rail]);
  useEffect(() => {
    if (!open) return;
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [open]);
  const signOut = useMutation({ mutationFn: () => post("/auth/logout"), onSettled: () => { client.clear(); go("/login"); } });
  return <div className={`shell ${rail ? "rail" : ""}`}>
    <a className="skip" href="#content">Skip to content</a>
    {open && <button className="scrim" aria-label="Close menu" onClick={() => setOpen(false)} />}
    <aside className={`side ${open ? "open" : ""}`}>
      <Link to="/overview" className="brand" aria-label="AegisAI overview"><img src="/emblem.svg" alt="" /><span>AegisAI</span></Link>
      <nav aria-label="Main">{NAV.map((g) => <div key={g.group} className="navgroup"><p>{g.group}</p>{g.items.map(([to, label, Icon]) => <NavLink key={to} to={to} className="navlink" title={rail ? label : undefined} aria-label={label}><Icon size={18} aria-hidden /><span>{label}</span></NavLink>)}</div>)}</nav>
      <div className="side-foot"><button className="btn ghost sm" onClick={() => setRail(!rail)} aria-label={rail ? "Expand sidebar" : "Collapse sidebar"} title={rail ? "Expand sidebar" : "Collapse sidebar"}><PanelLeft size={17} /></button></div>
    </aside>
    <div className="main">
      <div className="top">
        <button className="btn ghost icon menu-btn" aria-label="Open menu" aria-expanded={open} onClick={() => setOpen(true)}><Menu size={19} /></button>
        <form className="search" role="search" onSubmit={(e) => { e.preventDefault(); go(`/incidents?q=${encodeURIComponent(q)}`); }}><Search size={16} aria-hidden /><input aria-label="Search incidents by id, title or asset" placeholder="Search incidents" value={q} onChange={(e) => setQ(e.target.value)} /></form>
        <span className="grow" />
        <span className="hide-m"><Chip icon={<ListTree size={13} aria-hidden />}>{me.workspace}</Chip></span>
        <span role="status" className="hide-m"><Chip tone={live.state === "live" ? "good" : live.state === "offline" ? "bad" : ""}>{live.state === "live" ? "Live" : live.state === "offline" ? "Reconnecting" : "Connecting"}</Chip></span>
        <span className="hide-m nowrap" style={{ textAlign: "right", lineHeight: 1.25 }}><div>{me.name}</div><div className="small faint">{sentence(me.role)}</div></span>
        <button className="btn ghost icon" aria-label="Sign out" title="Sign out" onClick={() => signOut.mutate()}><LogOut size={17} /></button>
      </div>
      <main id="content" className="page" key={pathname}><Outlet /></main>
    </div></div>;
}
