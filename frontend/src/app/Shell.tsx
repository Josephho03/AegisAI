import { useMutation, useQueryClient } from "@tanstack/react-query";
import { BellRing, BookOpen, ChartNoAxesCombined, CircleHelp, Crosshair, FileText, Grid3x3, LayoutDashboard, LogOut, Menu, MessagesSquare, MonitorCheck, PanelLeft, Radar, Scale, ScrollText, Search, Server, Settings, ShieldAlert, SquareCheckBig, Swords, Users, Waypoints } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { post } from "../api/client";
import { Guide, Tour } from "../components/Guide";
import { useSpotlight } from "../components/motion";
import { DemoBar } from "../components/Demo";
import { Palette } from "../components/Palette";
import { Spaces } from "../components/Spaces";
import { sentence } from "../utils/format";
import { asset, DEMO } from "./demo";
import { GuideContext, useCan, useLab, useLive, useMe } from "./session";
import { keep, kept } from "../utils/keep";

const NAV = [
  { group: "Operations", items: [["/overview", "Overview", LayoutDashboard], ["/wall", "Live wall", Radar], ["/systems", "My systems", MonitorCheck, "live"], ["/incidents", "Incidents", ShieldAlert], ["/response", "Response", SquareCheckBig], ["/lab", "Attack range", Swords, "lab"]] },
  { group: "Intelligence", items: [["/hunt", "Hunt", Crosshair], ["/rules", "Detection rules", BellRing], ["/coverage", "ATT&CK coverage", Grid3x3], ["/analyst", "AI analyst", MessagesSquare], ["/relationships", "Relationships", Waypoints], ["/evaluation", "Evaluation", ChartNoAxesCombined, "lab"]] },
  { group: "Control", items: [["/assets", "Assets", Server], ["/playbooks", "Playbooks", BookOpen], ["/policies", "Policies", Scale]] },
  { group: "Administration", items: [["/reports", "Reports", FileText], ["/audit", "Audit", ScrollText], ["/team", "Team", Users, "admin"], ["/settings", "Settings", Settings]] },
] as const;

export function Shell() {
  const me = useMe(), admin = useCan("admin"), lab = useLab(), live = useLive(), go = useNavigate(), client = useQueryClient(), { pathname } = useLocation();
  const [rail, setRail] = useState(() => kept("aegis-rail") === "1"), [open, setOpen] = useState(false), [finding, setFinding] = useState(false);
  const [help, setHelp] = useState<"" | "guide" | "tour">(me.guide_seen ? "" : "guide");
  useSpotlight();
  useEffect(() => { setOpen(false); window.scrollTo(0, 0); }, [pathname]);
  useEffect(() => { keep("aegis-rail", rail ? "1" : "0"); }, [rail]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
      if (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey) && !document.querySelector("dialog[open]")) { e.preventDefault(); setFinding(true); }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  const signOut = useMutation({ mutationFn: () => post("/auth/logout"), onSettled: () => { client.clear(); go("/login"); } });
  const nav = NAV.map((g) => ({ ...g, items: g.items.filter((i) => !i[3] || (i[3] === "admin" ? admin : i[3] === (lab ? "lab" : "live"))) }));
  const play = useMemo(() => () => { setOpen(false); setHelp("guide"); }, []);
  const endTour = useCallback(() => setHelp(""), []);
  const closeGuide = (tour: boolean) => {
    setHelp(tour && innerWidth > 860 ? "tour" : "");
    if (!me.guide_seen) void post("/me/guide").then(() => client.invalidateQueries({ queryKey: ["me"] }), () => {}); // if it cannot be saved, the guide opens again next time
  };
  if (pathname === "/wall") return <GuideContext.Provider value={play}><main id="content"><Outlet /></main></GuideContext.Provider>;
  return <GuideContext.Provider value={play}><div className={`shell ${rail ? "rail" : ""}`}>
    <a className="skip" href="#content" onClick={(e) => { e.preventDefault(); document.getElementById("content")?.focus(); }}>Skip to content</a>
    {open && <button className="scrim" aria-label="Close menu" onClick={() => setOpen(false)} />}
    <aside className={`side ${open ? "open" : ""}`}>
      <Link to="/overview" className="brand" aria-label="AegisAI overview"><img src={asset("emblem.svg")} alt="" /><span>AegisAI</span></Link>
      <Spaces />
      <nav aria-label="Main">{nav.map((g) => <div key={g.group} className="navgroup"><p>{g.group}</p>{g.items.map(([to, label, Icon]) => <NavLink key={to} to={to} data-tour={to} className="navlink" title={rail ? label : undefined} aria-label={label}><Icon size={18} aria-hidden /><span>{label}</span></NavLink>)}</div>)}</nav>
      <div className="side-foot"><button className="btn ghost sm" onClick={() => setRail(!rail)} aria-label={rail ? "Expand sidebar" : "Collapse sidebar"} title={rail ? "Expand sidebar" : "Collapse sidebar"}><PanelLeft size={17} /></button></div>
    </aside>
    <div className="main">{DEMO && <DemoBar onGuide={play} />}
      <div className="top">
        <button className="btn ghost icon menu-btn" aria-label="Open menu" aria-expanded={open} onClick={() => setOpen(true)}><Menu size={19} /></button>
        <button className="find" onClick={() => setFinding(true)} aria-label="Search pages and incidents"><Search size={16} aria-hidden /><span>Go to anything</span><kbd>Ctrl K</kbd></button>
        <span className="grow" />
        <span role="status" className="row tight small muted hide-m"><span className={`livedot ${live.state === "live" ? "on" : ""}`} style={{ color: live.state === "live" ? "var(--success)" : live.state === "offline" ? "var(--critical)" : "var(--text-3)" }} />{DEMO ? "Recorded" : live.state === "live" ? "Live" : live.state === "offline" ? "Reconnecting" : "Connecting"}</span>
        <span className="hide-m nowrap" style={{ textAlign: "right", lineHeight: 1.25 }}><div>{me.name}</div><div className="small faint">{sentence(me.role)}</div></span>
        <button className="btn ghost icon" data-tour="help" aria-label="Open the interactive guide" title="Interactive guide" onClick={play}><CircleHelp size={18} /></button>
        {!DEMO && <button className="btn ghost icon" aria-label="Sign out" title="Sign out" onClick={() => signOut.mutate()}><LogOut size={17} /></button>}
      </div>
      <main id="content" className="page" tabIndex={-1} key={pathname}><Outlet /></main>
    </div></div>
    {finding && <Palette onClose={() => setFinding(false)} commands={[...nav.flatMap((g) => g.items.map(([to, label, icon]) => ({ label, icon, run: () => void go(to) }))), { label: "Play the interactive guide", icon: CircleHelp, run: play }, { label: "Open the user manual", icon: BookOpen, run: () => void window.open(asset("AegisAI-User-Manual.pdf"), "_blank", "noopener") }]} />}
    {help === "guide" && <Guide onClose={closeGuide} />}{help === "tour" && <Tour onClose={endTour} />}
  </GuideContext.Provider>;
}
