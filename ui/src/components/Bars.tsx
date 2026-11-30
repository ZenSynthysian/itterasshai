import { run, type Action } from "../lib/actions";
import { useStore } from "../lib/store";
import { app, sliceAt } from "../state/app";
import { openWindow, ui } from "../state/ui";
import { themes } from "../theme/motion";
import { Icon } from "./Icons";
import { SaveChip } from "../panels/exploit";
import { WindowsButton } from "../overlays/Windows";
import { ChecksecChips } from "../panels/recon";
import { RrChip } from "../panels/rr";
import { rr } from "../lib/rr";
import { perf } from "../lib/perf";

const TOOLS: [Action, string, string, string][] = [
  ["restart", "restart", "Restart", "⇧F5"], ["continue", "continue", "Continue", "F5"], ["next", "step-over", "Step over", "F8"],
  ["step", "step-into", "Step into", "F7"], ["finish", "step-out", "Step out", "⇧F7"], ["nexti", "stepi", "Over ins", "F10"],
  ["pause", "interrupt", "Pause", "F6"],
];

function RecordChip() {
  const rec = useStore(app, (s) => s.record);
  const state = useStore(app, (s) => s.state);
  const rrOn = useStore(rr, (s) => s.phase === "replaying");
  if (state === "none" || state === "exited" || rrOn) return null;
  return (
    <button className={`recchip ${rec.active ? "on" : ""} ${rec.replaying ? "replay" : ""}`} data-testid="record-chip" onClick={() => run("record")}
      title={rec.active ? "Recording: Ctrl+F7/F8/F10/F5 go backwards. Click to stop." : "Record execution so you can step backwards (reverse-step)"}>
      <span className="rdot" />{rec.active ? (rec.replaying ? "REPLAY" : "REC") : "Record"}
      {rec.active && rec.insns !== null && <span className="n">{rec.insns.toLocaleString()}</span>}
    </button>
  );
}

function HistoryChip() {
  const at = useStore(app, (s) => s.historyAt);
  const hist = useStore(app, (s) => s.history);
  if (at === null) return null;
  const i = hist.findIndex((h) => h.stopId === at);
  return (
    <button className="histchip" data-testid="history-chip" onClick={() => app.set({ historyAt: null })} title="Back to live (Esc)">
      HISTORY · {hist.length - 1 - i} stop{hist.length - 1 - i === 1 ? "" : "s"} back · Alt [ ] · Esc live
    </button>
  );
}

function StatePill() {
  const state = useStore(app, (s) => s.state);
  const stopId = useStore(app, (s) => s.stopId);
  const kind = useStore(app, (s) => s.reason?.kind);
  const label = { none: "NO PROCESS", running: "RUNNING", stopped: "STOPPED", exited: "EXITED" }[state];
  return (
    <span className={`pill ${state}`} data-testid="state-pill">
      {state === "stopped" && kind === "breakpoint" && <span key={stopId} className="ring go" />}
      <span className="dot" />{label}
    </span>
  );
}

export function TopBar() {
  const state = useStore(app, (s) => s.state);
  const hello = useStore(app, (s) => s.hello);
  const disasm = useStore(app, (s) => sliceAt(s, "disasm"));
  const zoom = useStore(ui, (s) => s.zoom);
  const file = hello?.file ? hello.file.split("/").pop() : null;
  const cur = disasm?.current != null ? disasm.insns[disasm.current]?.sym : null;
  const enabled = (a: Action) =>
    a === "pause" ? state === "running" : a === "continue" || a === "restart" ? state !== "running" : state === "stopped";
  return (
    <header className="topbar">
      <div className="brand"><span className="logo" /><span className="name">Itterasshai</span></div>
      <div className="target">
        {file && <span className="bin">./{file}</span>}
        <span className="info">{[hello?.pid && state !== "none" && state !== "exited" ? `pid ${hello.pid}` : null, state === "stopped" ? cur : null].filter(Boolean).join(" · ")}</span>
      </div>
      {zoom && <span className="zoom-badge" data-testid="zoom-badge">ZOOM · {zoom}</span>}
      <StatePill />
      <RecordChip />
      <RrChip />
      <SaveChip />
      <HistoryChip />
      <span className="spacer" />
      <nav className="toolbar" aria-label="Debugger controls">
        {TOOLS.map(([a, icon, label, key]) => (
          <button key={a} className={`tbtn ${a === "continue" ? "primary" : ""}`} disabled={!enabled(a)} onClick={() => run(a)} data-action={a}
            title={`${label} (${key})`}>
            <Icon name={icon} /><span className="tlabel">{a === "continue" && (state === "none" || state === "exited") ? "Start" : label}</span><kbd>{key}</kbd>
          </button>
        ))}
      </nav>
      <span className="spacer" />
      <WindowsButton />
      <button className="cmdbtn" onClick={() => ui.set({ paletteOpen: true, paletteSeed: "" })} data-testid="cmd-button">
        <Icon name="search" /><span className="lbl">Command…</span><kbd className="key">Ctrl K</kbd>
      </button>
      <button className="iconbtn" title="Settings" aria-label="Settings" data-testid="settings-button" onClick={() => openWindow("settings")}>
        <Icon name="settings" />
      </button>
      <button className="iconbtn" title="Switch theme" aria-label="Switch theme"
        onClick={() => ui.set((s) => ({ theme: themes[(themes.indexOf(s.theme as never) + 1) % themes.length] }))}>
        <Icon name="theme" />
      </button>
    </header>
  );
}

export function StatusBar() {
  const s = useStore(app, (x) => x);
  const theme = useStore(ui, (x) => x.theme);
  const metas = Object.values(s.meta).filter((m) => m.stopId === s.stopId);
  const ms = metas.reduce((a, m) => a + m.ms, 0);
  const p = useStore(perf, (x) => x.last);
  return (
    <footer className="statusbar" data-testid="statusbar">
      <span className={s.bridgeUp ? "ok" : "bad"} />
      <span>{s.bridgeUp ? "bridge connected" : s.consoleUp ? "bridge connecting…" : "connecting…"}</span>
      {s.stopId > 0 && <span>stop #{s.stopId} · {metas.length} slices in {ms.toFixed(0)} ms{metas.some((m) => m.error) ? " · errors" : ""}</span>}
      {p && <span>stop → painted {p.total.toFixed(0)} ms (render {p.render.toFixed(1)} ms)</span>}
      <ChecksecChips />
      {s.hello && <span>gdb {s.hello.gdb} · pwndbg {s.hello.pwndbg}</span>}
      {s.rapid && <span className="c-warn">rapid-step: effects off</span>}
      <span className="spacer" />
      <span>Theme: {theme}</span>
    </footer>
  );
}
