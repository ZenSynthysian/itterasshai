// Settings: everything that's otherwise a `:` command in Ctrl+K, in one place, plus what's
// remembered for this binary (with a way to forget it) and the versions in use.

import { useState } from "react";
import { useStore } from "../lib/store";
import { setReplay, xp } from "../lib/exploit";
import { app } from "../state/app";
import { consoleLink } from "../lib/conn";
import { toast, ui } from "../state/ui";
import { themes } from "../theme/motion";
import { useUserPtrMode } from "./HeapMap";

export type MotionPref = "system" | "on" | "off";

/** Everything saved per binary, by prefix (the suffix is the target path). */
const PER_BINARY: { prefix: string; label: string; count: (v: string) => string }[] = [
  { prefix: "itt.script:", label: "Exploit script", count: (v) => `${v.split("\n").length} lines` },
  { prefix: "itt.bps:", label: "Breakpoints", count: (v) => `${safeLen(v)}` },
  { prefix: "itt.watch:", label: "Watch expressions", count: (v) => `${safeLen(v)}` },
  { prefix: "itt.types:", label: "Your C types", count: (v) => `${v.split("\n").length} lines` },
];
function safeLen(v: string) { try { return (JSON.parse(v) as unknown[]).length; } catch { return 0; } }
function store(): Storage | null { try { return localStorage; } catch { return null; } }

export function SettingsView() {
  const s = useStore(ui, (x) => x);
  const hello = useStore(app, (x) => x.hello);
  const replay = useStore(xp, (x) => x.replay);
  const [mem, setMem] = useUserPtrMode();
  const [, bump] = useState(0);
  const target = hello?.target ?? hello?.file ?? "default";
  const ls = store();
  const remembered = PER_BINARY.map((p) => ({ ...p, key: p.prefix + target, value: ls?.getItem(p.prefix + target) ?? null }));

  const forget = (keys: string[]) => {
    keys.forEach((k) => ls?.removeItem(k));
    bump((n) => n + 1);
    toast("Forgotten. The script and types already loaded stay until the next session.", "ok");
  };

  return (
    <div className="settings" data-testid="settings">
      <section>
        <h3>Appearance</h3>
        <div className="set-row">
          <span>Theme</span>
          <div className="swatches">
            {themes.map((t) => (
              <button key={t} data-theme-swatch={t} className={`swatch ${s.theme === t ? "on" : ""}`} onClick={() => ui.set({ theme: t })} title={t}>
                <span className="sw" data-theme-scope={t}><i /><i /><i /></span>{t}
              </button>
            ))}
          </div>
        </div>
        <div className="set-row">
          <span>Motion <small>animations, flashes, smooth scrolling</small></span>
          <Seg value={s.motion} options={[["system", "follow system"], ["on", "on"], ["off", "off"]]} onChange={(v) => ui.set({ motion: v as MotionPref })} testid="set-motion" />
        </div>
      </section>

      <section>
        <h3>Disassembly</h3>
        <div className="set-row">
          <span>Default view</span>
          <Seg value={s.disasmMode} options={[["function", "whole function"], ["near", "lines around pc"], ["graph", "graph"]]}
            onChange={(v) => ui.set({ disasmMode: v as typeof s.disasmMode })} testid="set-disasm" />
        </div>
        <div className="set-row">
          <span>Lines around pc <small>"near" view</small></span>
          <input type="number" min={5} max={400} value={s.disasmLines} data-testid="set-lines"
            onChange={(e) => { const n = Number(e.target.value); if (Number.isFinite(n)) ui.set({ disasmLines: Math.max(5, Math.min(400, Math.round(n))) }); }} />
        </div>
        <div className="set-row">
          <span>pwndbg context in the console <small>the panels show it already</small></span>
          <div className="seg">
            <button onClick={() => consoleLink.type("itt context on")}>show</button>
            <button onClick={() => consoleLink.type("itt context off")}>hide</button>
          </div>
        </div>
      </section>

      <section>
        <h3>Heap & exploit</h3>
        <div className="set-row">
          <span>Heap addresses</span>
          <Seg value={mem ? "user" : "chunk"} options={[["chunk", "chunk header"], ["user", "user pointer (chunk + 0x10)"]]} onChange={(v) => setMem(v === "user")} testid="set-heap" />
        </div>
        <div className="set-row">
          <span>⇧F5 restarts and replays the exploit script</span>
          <Seg value={replay ? "on" : "off"} options={[["on", "on"], ["off", "off"]]} onChange={(v) => setReplay(v === "on")} testid="set-replay" />
        </div>
      </section>

      <section>
        <h3>Layout</h3>
        <div className="set-row">
          <span>Panel sizes and open windows <small>saved in this browser for port {location.port || "80"}</small></span>
          <button className="tbtn" data-testid="set-reset-layout" onClick={() => {
            ui.set({ sizes: { left: 330, right: 420, bottomCenter: 250, bottomRight: 300, bottomLeft: 178 }, windows: ui.get().windows.filter((w) => w.kind === "settings"), zoom: null });
            toast("Layout reset", "ok");
          }}>Reset layout</button>
        </div>
      </section>

      <section>
        <h3>Remembered for this binary <small className="mono">{target}</small></h3>
        <table className="grid set-mem" data-testid="set-remembered">
          <tbody>
            {remembered.map((r) => (
              <tr key={r.prefix}>
                <td>{r.label}</td>
                <td className="c-muted">{r.value === null ? "nothing saved" : r.count(r.value)}</td>
                <td>{r.value !== null && <button className="tbtn" onClick={() => forget([r.key])} aria-label={`Forget ${r.label}`}>forget</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <button className="tbtn" style={{ marginTop: 6 }} disabled={remembered.every((r) => r.value === null)} data-testid="set-forget-all"
          onClick={() => forget(remembered.map((r) => r.key))}>Forget all for this binary</button>
      </section>

      <section>
        <h3>About</h3>
        <div className="set-about mono">
          <div>bridge {hello?.bridge ?? "?"} · protocol {hello?.protocol ?? "?"}</div>
          <div>{hello?.gdb ? `GDB ${hello.gdb.split("\n")[0].replace(/^GNU gdb\s*(\([^)]*\)\s*)?/, "")}` : ""}{hello?.pwndbg ? ` · pwndbg ${hello.pwndbg}` : ""}</div>
          <div className="c-muted">Checking the setup: <b>itterasshai doctor</b> in a terminal</div>
        </div>
      </section>
    </div>
  );
}

function Seg({ value, options, onChange, testid }: { value: string; options: [string, string][]; onChange: (v: string) => void; testid?: string }) {
  return (
    <div className="seg" role="radiogroup" data-testid={testid}>
      {options.map(([v, label]) => (
        <button key={v} role="radio" aria-checked={value === v} className={value === v ? "on" : ""} onClick={() => onChange(v)}>{label}</button>
      ))}
    </div>
  );
}
