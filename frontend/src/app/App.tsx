import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense } from "react";
import { BrowserRouter, HashRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { api, ApiError, setCsrf } from "../api/client";
import type { Me } from "../api/types";
import { PasswordForm } from "../components/Security";
import { Empty, Toasts } from "../components/ui";
import { Assets, AssetPage } from "../pages/Assets";
import { Coverage } from "../pages/Coverage";
import { Hunt } from "../pages/Hunt";
import { Rules } from "../pages/Rules";
import { Team } from "../pages/Team";
import { Analyst } from "../pages/Analyst";
import { Audit, ReportPage, Reports } from "../pages/Records";
import { IncidentPage } from "../pages/Incident";
import { Incidents } from "../pages/Incidents";
import { Lab } from "../pages/Lab";
import { Login } from "../pages/Login";
import { Playbooks, Policies } from "../pages/Policy";
import { Response } from "../pages/Response";
import { SettingsPage } from "../pages/Settings";
import { Systems } from "../pages/Systems";
import { asset, DEMO } from "./demo";
import { LiveProvider, MeProvider } from "./session";
import { Shell } from "./Shell";

const Overview = lazy(() => import("../pages/Overview"));
const Evaluation = lazy(() => import("../pages/Evaluation"));
const Wall = lazy(() => import("../pages/Wall"));
const Relationships = lazy(() => import("../pages/Relationships"));

function Gate() {
  const client = useQueryClient();
  const me = useQuery({ queryKey: ["me"], queryFn: async () => {
    const m = await api<Me>("/me"), before = client.getQueryData<Me>(["me"]);
    setCsrf(m.csrf_token);
    // Nothing from one side may be shown on the other.
    if (before && before.workspace.id !== m.workspace.id) client.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    return m;
  }, retry: false, staleTime: 2_000, refetchInterval: 60_000 });
  if (me.isPending) return <div role="status" className="empty" style={{ minHeight: "100vh", alignContent: "center" }}>Opening AegisAI</div>;
  if (me.error instanceof ApiError && me.error.status === 401) return <Navigate to="/login" replace />;
  if (!me.data) return <Empty title="AegisAI is not reachable">{me.error?.message}<div style={{ marginTop: 12 }}><button className="btn" onClick={() => void me.refetch()}>Try again</button></div></Empty>;
  if (me.data.must_change_password) return <main className="solo"><div className="brand"><img src={asset("emblem.svg")} alt="" /><span>AegisAI</span></div><div className="card"><PasswordForm first /></div></main>;
  return <MeProvider value={me.data}><LiveProvider key={me.data.workspace.id}><Shell /></LiveProvider></MeProvider>;
}

const wait = (node: React.ReactNode) => <Suspense fallback={<div className="skel" style={{ height: 320 }} role="status"><span className="sr">Loading</span></div>}>{node}</Suspense>;

const client = new QueryClient({ defaultOptions: { queries: { retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500), refetchOnWindowFocus: true, staleTime: 2_000 } } });

const Router = DEMO ? HashRouter : BrowserRouter; // a page host for static files knows no other addresses

export function App() {
  return <QueryClientProvider client={client}><Toasts><Router><Routes>
    <Route path="/login" element={<Login />} />
    <Route element={<Gate />}>
      <Route path="wall" element={wait(<Wall />)} />
      <Route index element={<Navigate to={DEMO ? "/lab" : "/overview"} replace />} />
      <Route path="overview" element={wait(<Overview />)} /><Route path="incidents" element={<Incidents />} /><Route path="incidents/:id" element={<IncidentPage />} />
      <Route path="systems" element={<Systems />} /><Route path="assets" element={<Assets />} /><Route path="assets/:id" element={<AssetPage />} /><Route path="analyst" element={<Analyst />} />
      <Route path="relationships" element={wait(<Relationships />)} /><Route path="evaluation" element={wait(<Evaluation />)} /><Route path="response" element={<Response />} />
      <Route path="hunt" element={<Hunt />} /><Route path="rules" element={<Rules />} /><Route path="coverage" element={<Coverage />} /><Route path="team" element={<Team />} />
      <Route path="playbooks" element={<Playbooks />} /><Route path="policies" element={<Policies />} /><Route path="lab" element={<Lab />} />
      <Route path="reports" element={<Reports />} /><Route path="reports/:id" element={<ReportPage />} /><Route path="audit" element={<Audit />} /><Route path="settings" element={<SettingsPage />} />
      <Route path="*" element={<Empty title="This page does not exist"><Link to="/overview">Go to the overview</Link></Empty>} />
    </Route></Routes></Router></Toasts></QueryClientProvider>;
}
