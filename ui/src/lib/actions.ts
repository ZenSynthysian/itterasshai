// Debugger actions. Stepping/continuing is *typed into the console* so GDB's prompt, history and
// readline behave exactly as if the user typed it (see bridge/core_plugins/control.py).

import { app } from "../state/app";
import { toast } from "../state/ui";
import { bridge, consoleLink } from "./conn";
import { runScript, scriptHasCode, xp } from "./exploit";
import { rrReplaying, rrRestart } from "./rr";

export type Action = "start" | "restart" | "continue" | "next" | "step" | "finish" | "nexti" | "stepi" | "pause"
  | "rcontinue" | "rnext" | "rstep" | "rfinish" | "rnexti" | "rstepi" | "record";

const REVERSE: Partial<Record<Action, [string, string]>> = {
  rcontinue: ["reverse-continue", "reverse-continue"], rnext: ["reverse-next", "reverse-nexti"],
  rstep: ["reverse-step", "reverse-stepi"], rfinish: ["reverse-finish", "reverse-finish"],
  rnexti: ["reverse-nexti", "reverse-nexti"], rstepi: ["reverse-stepi", "reverse-stepi"],
};

const pioManaged = () => app.get().io.available && app.get().io.tube !== null;
const hasSource = () => !!app.get().slices.disasm?.source;

/** The call at pc, if pc is on one: where it goes decides what "step into" does. */
function callAtPc() {
  const d = app.get().slices.disasm;
  const i = d && d.current !== null ? d.insns[d.current] : null;
  return i?.is_call ? i : null;
}

export async function setRecording(on: boolean): Promise<void> {
  try {
    await bridge.call("record.set", { on });
  } catch (e) {
    toast(`Recording: ${(e as Error).message}`, "danger");
  }
}

interface StartPlan { plan: "main" | "libc" | "entry" | "none"; entry: string | null; arg0: string | null; dynamic: boolean | null }

// Stripped dynamic binaries stop in __libc_start_main first; then we hop to main (its 1st argument).
// Only hop from a stop that really is in __libc_start_main: pio's own startup stops at its entry
// tbreak too, and under load that stop can reach us before pio continues.
let hopToMain: string | null = null;
let checkedStop = -1;

app.subscribe(() => {
  const s = app.get();
  if (!hopToMain) return;
  if (s.state === "exited") { hopToMain = null; return; }
  if (s.state !== "stopped" || s.reason?.kind !== "breakpoint" || s.stopId === checkedStop) return;
  checkedStop = s.stopId;
  const reg = hopToMain;
  void bridge.call<{ sym: string | null }>("addr.resolve", { expr: "$pc" }).then(async (pc) => {
    if (!pc.sym?.startsWith("__libc_start_main") || hopToMain !== reg) return; // not our stop: keep waiting
    hopToMain = null;
    try {
      const m = await bridge.call<{ addr: string }>("addr.resolve", { expr: reg });
      consoleLink.type(`tbreak *${m.addr}`);
      consoleLink.type(pioManaged() ? "continue &" : "continue");
      toast(`Stripped binary: main is ${m.addr} (from __libc_start_main's ${reg})`);
    } catch {
      toast("Stopped in __libc_start_main; couldn't read main's address", "warn");
    }
  }, () => {});
});

/** Is pwnio loaded? Ask the bridge if the UI hasn't heard yet (right after connecting). */
export async function pioAvailable(): Promise<boolean> {
  if (app.get().io.available) return true;
  try {
    const r = await bridge.call<{ available: boolean; tube: number | null }>("io.status");
    if (r.available) app.set({ io: { available: true, tube: r.tube } });
    return r.available;
  } catch {
    return false;
  }
}

async function startProgram() {
  const io = await pioAvailable();
  let plan: StartPlan = { plan: "main", entry: null, arg0: null, dynamic: true };
  try {
    plan = await bridge.call<StartPlan>("exec.start_plan");
  } catch {
    /* older bridge: assume main */
  }
  if (!io) {
    consoleLink.type(plan.plan === "main" ? "start" : "starti");
    return;
  }
  switch (plan.plan) {
    case "main":
      consoleLink.type("tbreak main");
      // Static binaries: `starti` lands on the entry point itself, so pio's -b startup would run into
      // our breakpoint and then `continue &` past it. A foreground `pio run` stops and stays stopped.
      consoleLink.type(plan.dynamic === false ? "pio run" : "pio run -b");
      break;
    case "libc":
      consoleLink.type("set breakpoint pending on");
      consoleLink.type("tbreak __libc_start_main");
      hopToMain = plan.arg0;
      consoleLink.type("pio run -b");
      break;
    case "entry":
      consoleLink.type(`tbreak *${plan.entry}`);
      consoleLink.type("pio run"); // foreground: pio's -b startup would continue past the entry stop
      break;
    default:
      consoleLink.type("pio run -b");
      toast("No main, libc or fixed entry point to stop at: the program is running. Press F6 to pause.", "warn");
  }
}

export async function run(action: Action) {
  const { state } = app.get();
  if (action === "restart" && rrReplaying()) return rrRestart();
  if (rrReplaying() && (action === "start" || (action === "continue" && (state === "none" || state === "exited")))) {
    return toast("This is an rr replay: ⇧F5 goes back to its start; End replay (rr window) to run the program normally", "warn");
  }
  if (action === "restart" && xp.get().replay && scriptHasCode()) {
    // ⇧F5 with a script: restart through pio and replay it (stops at your breakpoints).
    return runScript({ restart: true });
  }
  if (action === "start" || action === "restart" || (action === "continue" && (state === "none" || state === "exited"))) {
    return startProgram();
  }
  if (action === "record") {
    if (state !== "stopped") return toast("Stop the program first: recording starts from a stop", "warn");
    return setRecording(!app.get().record.active);
  }
  if (action === "pause") {
    if (state !== "running") return;
    if (pioManaged()) {
      try {
        await bridge.call("exec.interrupt");
      } catch (e) {
        toast(`Pause failed: ${(e as Error).message}`, "danger");
      }
    } else {
      consoleLink.send("\x03"); // foreground run: Ctrl-C on GDB's terminal
    }
    return;
  }
  if (state !== "stopped") {
    toast(state === "running" ? "The program is running: pause it first (F6)" : "Start the program first (F5)", "warn");
    return;
  }
  const rec = app.get().record;
  const rev = REVERSE[action];
  if (rev) {
    if (!rec.active && !rrReplaying()) return toast("Reverse needs a recording: Record in the top bar (here, no libc), or an rr replay (Ctrl+K → rr)", "warn");
    // Against rr, GDB's reverse-finish / reverse-nexti across a call take about a minute; running
    // back to the exact call instruction with a temporary breakpoint takes under a second.
    const kind = action === "rfinish" ? "finish" : (action === "rnexti" || (action === "rnext" && !hasSource())) ? "over" : null;
    if (rrReplaying() && kind) {
      const t = await bridge.call<{ addr: string | null }>("rr.reverse_target", { kind }).catch(() => ({ addr: null }));
      if (t.addr) {
        consoleLink.type(`tbreak *${t.addr}`);
        consoleLink.type("reverse-continue");
        return;
      }
    }
    consoleLink.type(hasSource() ? rev[0] : rev[1]);
    return;
  }
  const call = callAtPc();
  // Step into enters this binary's own functions; PLT/library calls are stepped over (nobody wants
  // to land in _dl_runtime_resolve). Shift+F10 still steps into anything.
  const intoLib = action === "step" && !hasSource() && call && call.call_kind !== "user" && call.call_kind !== "indirect";
  const cmd: Record<string, string> = {
    continue: pioManaged() ? "continue &" : "continue",
    next: hasSource() ? "next" : "nexti",
    step: hasSource() ? "step" : intoLib ? "nexti" : "stepi",
    finish: "finish",
    nexti: "nexti",
    stepi: "stepi",
  };
  if (intoLib) hintOnce("lib-step", `Stepped over ${targetName(call!)}: it's library code. Shift+F10 steps into it anyway.`);
  // GDB's recorder can't follow libc built for x86-64-v3 (AVX2/BMI2 everywhere), so a recording
  // pauses around library calls: stop, run the call, record again. History before it is lost.
  const overLib = rec.active && !rec.replaying && call && call.call_kind !== "user" &&
    (cmd[action] === "nexti" || action === "next" || action === "finish");
  if (rec.active && !rec.replaying && action === "continue") {
    consoleLink.type("record stop");
    consoleLink.type(cmd.continue);
    toast("Recording stopped: continuing runs library code GDB can't record here", "warn");
    return;
  }
  if (overLib) {
    consoleLink.type("record stop");
    consoleLink.type(cmd[action]);
    consoleLink.type("record full");
    toast(`Recording restarted after ${targetName(call!)}: GDB can't record this libc, so earlier history is gone`, "warn");
    return;
  }
  consoleLink.type(cmd[action]);
}

function targetName(i: { target_sym?: string | null; op_str: string }): string {
  return i.target_sym ?? i.op_str;
}

const hinted = new Set<string>();
function hintOnce(key: string, text: string) {
  if (hinted.has(key)) return;
  hinted.add(key);
  toast(text);
}
