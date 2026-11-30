// rr: record a run, replay it in this session with reverse execution (bridge: core_plugins/rr.py).

import { app } from "../state/app";
import { toast } from "../state/ui";
import { bridge, consoleLink } from "./conn";
import { ensureScriptLoaded, xp } from "./exploit";
import { createStore } from "./store";

export interface RrTrace { path: string; made: number; exit: number | null; label: string }
export interface RrState {
  available: boolean; paranoid: number | null; phase: "idle" | "recording" | "recorded" | "replaying";
  trace: string | null; port: number | null; error: string | null; exit: number | null; traces: RrTrace[];
}

export const rr = createStore<RrState>({ available: false, paranoid: null, phase: "idle", trace: null, port: null, error: null, exit: null, traces: [] });

bridge.onNote((method, p) => {
  if (method === "rr.state") {
    const prev = rr.get();
    rr.set(p as RrState);
    if (p.error && p.error !== prev.error) toast(`rr: ${p.error.split("\n")[0].slice(0, 160)}`, "danger");
    else if (p.phase === "recorded" && prev.phase === "recording") toast("rr: recording saved. Replay it to step backwards anywhere (rr window or Ctrl+K → rr replay)");
  } else if (method === "bridge.resync") {
    void bridge.call<RrState>("rr.status").then((s) => rr.set(s), () => {});
  }
});

export const rrReplaying = () => rr.get().phase === "replaying";

/** Record a fresh run under rr. With the script: the exploit script drives it (sendline, …). */
export async function rrRecord(withScript: boolean, args = "") {
  ensureScriptLoaded();
  try {
    if (withScript) xp.set({ running: true, lines: {} }); // before: progress may beat the reply
    const r = await bridge.call<RrState & { run: number | null }>("rr.record", { args, code: withScript ? xp.get().code : null });
    rr.set(r);
    if (r.run) xp.set((s) => (s.run >= r.run! ? {} : { run: r.run! }));
    else if (withScript) xp.set({ running: false });
    toast(withScript ? "rr: recording, driven by the exploit script" : "rr: recording. Use Program I/O to talk to the program, then Stop");
  } catch (e) {
    toast(`rr record: ${(e as Error).message}`, "danger");
  }
}

export async function rrStop() {
  try {
    if (rr.get().phase === "replaying") consoleLink.type("disconnect");
    rr.set(await bridge.call<RrState>("rr.stop", {}, 20_000));
  } catch (e) {
    toast(`rr: ${(e as Error).message}`, "danger");
  }
}

/** Replay a trace: start rr's gdbserver, connect this GDB to it, show the panels. */
export async function rrReplay(trace?: string) {
  try {
    if (app.get().state === "running") await bridge.call("exec.interrupt").catch(() => {});
    const s = await bridge.call<RrState & { connect: string[] }>("rr.replay", trace ? { trace } : {}, 30_000);
    rr.set(s);
    for (const c of s.connect) consoleLink.type(c);
    // Connecting doesn't produce a stop event: ask for the panels once GDB is attached.
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const st = await bridge.call<RrState>("rr.sync").catch(() => null);
      if (st && app.get().state === "stopped") break;
    }
    toast("rr replay: reverse works everywhere now (Ctrl+F5/F7/F8/F10). ⇧F5 goes back to the start");
  } catch (e) {
    toast(`rr replay: ${(e as Error).message}`, "danger");
  }
}

/** ⇧F5 during a replay: back to the start of the recording (rr supports `run`). */
export function rrRestart() {
  consoleLink.type("pi gdb.execute('set confirm off'); gdb.execute('run'); gdb.execute('set confirm on')");
}
