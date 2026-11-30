import { MotionConfig } from "motion/react";
import { useEffect } from "react";
import { useStore } from "./lib/store";
import { app } from "./state/app";
import { ui } from "./state/ui";
import { Dock } from "./components/Dock";
import { StatusBar, TopBar } from "./components/Bars";
import { useMotionOn } from "./components/common";
import { Palette } from "./overlays/Palette";
import { WindowLayer } from "./overlays/Windows";

function Toast() {
  const t = useStore(ui, (s) => s.toast);
  return t ? <div className={`toast ${t.tone}`} role="status">{t.text}</div> : null;
}

function ExitCover() {
  const exited = useStore(app, (s) => s.exited);
  if (exited === undefined) return null;
  return (
    <div className="exitcover" data-testid="gdb-exited">
      <div>
        <h3 style={{ margin: "0 0 6px" }}>GDB has exited ({exited})</h3>
        <p className="c-muted" style={{ margin: 0 }}>Run <code>itterasshai ./binary</code> again to start a new session.</p>
      </div>
    </div>
  );
}

export function App() {
  const motionOn = useMotionOn();
  useEffect(() => {
    document.documentElement.classList.toggle("motion-on", motionOn);
    document.documentElement.classList.toggle("motion-off", !motionOn);
  }, [motionOn]);
  return (
    <MotionConfig reducedMotion={motionOn ? "never" : "always"}>
      <div className="shell">
        <TopBar />
        <Dock />
        <StatusBar />
      </div>
      <WindowLayer />
      <Palette />
      <Toast />
      <ExitCover />
    </MotionConfig>
  );
}
