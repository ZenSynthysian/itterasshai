// rr window and top-bar chip.

import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { rr, rrRecord, rrReplay, rrStop, type RrState } from "../lib/rr";
import { scriptHasCode, xp } from "../lib/exploit";
import { useStore } from "../lib/store";
import { openWindow } from "../state/ui";

export function RrChip() {
  const s = useStore(rr, (x) => x);
  if (s.phase === "idle") return null;
  const label = { recording: "RR ● REC", recorded: "RR trace ▸ Replay", replaying: "RR ⏪ REPLAY", idle: "" }[s.phase];
  return (
    <button className={`recchip rr ${s.phase}`} data-testid="rr-chip" title="rr (click: rr window)" onClick={() => openWindow("rr")}>
      <span className="rdot" />{label}
    </button>
  );
}

export function RrView() {
  const s = useStore(rr, (x) => x);
  const running = useStore(xp, (x) => x.running);
  const code = useStore(xp, (x) => x.code);
  const [args, setArgs] = useState("");
  useEffect(() => { void bridge.call<RrState>("rr.status").then((x) => rr.set(x), () => {}); }, []);
  const zen = !!s.error && /Zen|SpecLockMap/i.test(s.error);
  const hasScript = scriptHasCode();
  void code;
  return (
    <div className="pbody rrview" data-testid="rr">
      <div className="section">
        rr {s.available ? <span className="c-ok">installed</span> : <span className="c-danger">not installed</span>}
        {" · "}perf_event_paranoid {s.paranoid ?? "?"} {s.paranoid !== null && s.paranoid > 1 ? <span className="c-warn">(needs ≤ 1)</span> : <span className="c-ok">ok</span>}
        {" · "}<b data-testid="rr-phase">{s.phase}</b>
      </div>
      {s.error && (
        <div className="ovf danger" data-testid="rr-error">
          {zen ? <>rr needs the AMD Zen workaround: run <code>sudo systemctl start zen_workaround</code> (or <code>enable --now</code> to keep it across reboots), then record again.</>
            : <span className="mono">{s.error}</span>}
        </div>
      )}
      <div className="rr-actions">
        {s.phase !== "recording" && s.phase !== "replaying" && (
          <>
            <button className="tbtn primary" disabled={!s.available || running || !hasScript} onClick={() => rrRecord(true, args)} data-testid="rr-record-script"
              title={hasScript ? "Run the program under rr record, driven by your exploit script" : "Write an exploit script first (Ctrl+K → exploit script)"}>● Record with the script</button>
            <button className="tbtn" disabled={!s.available} onClick={() => rrRecord(false, args)} data-testid="rr-record"
              title="Record an interactive run: talk to it in Program I/O, then Stop">● Record (interactive)</button>
            <input value={args} onChange={(e) => setArgs(e.target.value)} placeholder="program arguments" aria-label="Program arguments" />
          </>
        )}
        {s.phase === "recording" && <button className="tbtn primary" onClick={rrStop} data-testid="rr-stop">■ Stop recording</button>}
        {(s.phase === "recorded" || (s.phase === "idle" && s.traces.length > 0)) && (
          <button className="tbtn primary" onClick={() => rrReplay()} data-testid="rr-replay">⏪ Replay latest</button>
        )}
        {s.phase === "replaying" && <button className="tbtn" onClick={rrStop} data-testid="rr-end">End replay</button>}
      </div>
      {s.phase === "replaying" && (
        <div className="foot">Replaying: F5/F7/F8/F10 go forward, <b>Ctrl+</b>F5/F7/F8/F10 go backwards (libc too), ⇧F5 returns to the start.
          Breakpoints and watch expressions work both ways. The input is the recorded one.</div>
      )}
      {s.traces.length > 0 && (
        <>
          <div className="section">traces (this session; deleted when GDB exits)</div>
          {[...s.traces].reverse().map((t) => (
            <div key={t.path} className="row">
              <span className="grow mono" title={t.path}>{t.label} · {new Date(t.made * 1000).toLocaleTimeString()}</span>
              <span className="c-muted">{t.exit === null ? "recording" : `exit ${t.exit}`}</span>
              <button className="tbtn" disabled={s.phase === "recording"} onClick={() => rrReplay(t.path)}>replay</button>
            </div>
          ))}
        </>
      )}
      <div className="foot c-muted">rr records the whole run, then replays it identically: step backwards through anything,
        libc included. GDB's own Record (top bar) can't follow libc on this machine.</div>
    </div>
  );
}
