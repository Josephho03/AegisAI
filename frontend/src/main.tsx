import "@fontsource-variable/hanken-grotesk/index.css";
import "@fontsource-variable/saira/standard.css";
import "@fontsource/ibm-plex-mono/400.css";
import "./design/app.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app/App";
import { DEMO } from "./app/demo";

if (DEMO) await import("../demo/install");

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
