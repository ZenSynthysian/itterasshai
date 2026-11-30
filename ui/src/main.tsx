import "@fontsource/geist-sans/400.css";
import "@fontsource/geist-sans/500.css";
import "@fontsource/geist-sans/600.css";
import "@fontsource/geist-sans/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/700.css";
import "./theme/tokens.css";
import "./styles/app.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { installKeys, trackPanelFocus } from "./lib/keys";
import { installPerf } from "./lib/perf";
import { app } from "./state/app";
import { ui } from "./state/ui";
import { xp } from "./lib/exploit";
import "./lib/usertypes"; // reloads your saved C types into each new session
import "./lib/session"; // breakpoints remembered per binary
import "./lib/notes"; // the session timeline, per binary
import { bridge } from "./lib/conn";

installKeys();
trackPanelFocus();
installPerf();
// Read-only handle for the e2e tests and for poking around in devtools.
(window as unknown as { __itt: unknown }).__itt = { app, ui, xp, bridge };

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
