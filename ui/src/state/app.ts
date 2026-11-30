import { createStore } from "../lib/store";
import type { Breakpoint, Hello, InferiorState, Reason, Slices } from "../lib/types";
import { rapidStepThresholdPerSec } from "../theme/motion";

export interface SliceMeta { stopId: number; ms: number; slow: boolean; error?: string; traceback?: string }

export interface AppState {
  consoleUp: boolean;
  bridgeUp: boolean;
  exited: number | null | undefined; // gdb exited (undefined = still running)
  hello?: Hello;
  state: InferiorState;
  stopId: number;
  reason?: Reason;
  pc?: string;
  exitCode?: number | null;
  slices: Slices;
  meta: Record<string, SliceMeta>;
  breakpoints: Breakpoint[];
  io: { available: boolean; tube: number | null };
  rapid: boolean; // stepping faster than the threshold: skip effects
  stopTimes: number[];
  // Stop history: the pushed slices of the last HISTORY stops, so you can look back without
  // re-running. historyAt = the stop being viewed (null = live).
  history: HistEntry[];
  historyAt: number | null;
  record: RecordState;
}

export interface HistEntry { stopId: number; slices: Partial<Slices>; pc?: string }
export interface RecordState { active: boolean; replaying: boolean; insns: number | null; method: string | null }
export const HISTORY = 300;
const HISTORIC = new Set(["regs", "disasm", "stack", "backtrace", "frame"]);

export const app = createStore<AppState>({
  consoleUp: false,
  bridgeUp: false,
  exited: undefined,
  state: "none",
  stopId: 0,
  slices: {},
  meta: {},
  breakpoints: [],
  io: { available: false, tube: null },
  rapid: false,
  stopTimes: [],
  history: [],
  historyAt: null,
  record: { active: false, replaying: false, insns: null, method: null },
});

/** A slice as the panels should show it: the viewed history entry's, or live. */
export function sliceAt<K extends keyof Slices>(s: AppState, name: K): Slices[K] {
  if (s.historyAt === null) return s.slices[name];
  return s.history.find((h) => h.stopId === s.historyAt)?.slices[name] as Slices[K];
}

function remember(history: HistEntry[], stopId: number, name: string, data: unknown, pc?: string): HistEntry[] {
  if (!HISTORIC.has(name)) return history;
  const last = history[history.length - 1];
  if (last && last.stopId === stopId) {
    return [...history.slice(0, -1), { ...last, pc: pc ?? last.pc, slices: { ...last.slices, [name]: data } }];
  }
  return [...history, { stopId, pc, slices: { [name]: data } }].slice(-HISTORY);
}

type Note = { method: string; params: Record<string, any> };

/** Apply one bridge notification. Pure apart from the clock; exported for tests. */
export function applyNote(s: AppState, n: Note, now = performance.now()): Partial<AppState> | null {
  const p = n.params;
  switch (n.method) {
    case "inferior.state": {
      const hello = s.hello && p.pid !== undefined && p.pid !== s.hello.pid ? { ...s.hello, pid: p.pid } : s.hello;
      if (p.state === "stopped") {
        if (p.stop_id < s.stopId) return null;
        const stopTimes = [...s.stopTimes.filter((t) => now - t < 1000), now];
        return {
          state: "stopped", stopId: p.stop_id, reason: p.reason, pc: p.pc, hello,
          stopTimes, rapid: stopTimes.length > rapidStepThresholdPerSec,
          historyAt: p.stop_id > s.stopId ? null : s.historyAt, // a new stop: back to live
        };
      }
      if (p.state === "exited") return { state: "exited", exitCode: p.exit_code, hello };
      return { state: p.state, hello };
    }
    case "state.update": {
      if (p.stop_id < s.stopId) return null; // stale: a newer stop already arrived
      return {
        stopId: Math.max(s.stopId, p.stop_id),
        slices: { ...s.slices, [p.slice]: p.data },
        history: remember(s.history, p.stop_id, p.slice, p.data, s.pc),
        ...(p.slice === "record" ? { record: p.data as RecordState } : {}),
        meta: { ...s.meta, [p.slice]: { stopId: p.stop_id, ms: p.ms, slow: p.slow } },
      };
    }
    case "state.error": {
      if (p.stop_id < s.stopId) return null;
      return { meta: { ...s.meta, [p.slice]: { stopId: p.stop_id, ms: p.ms, slow: false, error: p.error, traceback: p.traceback } } };
    }
    case "bp.changed":
      return { breakpoints: p.breakpoints };
    case "record.state":
      return { record: p as RecordState };
    default:
      return null;
  }
}

/** Step through the stop history: dir -1 = older, +1 = newer (past the newest = live). */
export function historyStep(dir: -1 | 1): boolean {
  const s = app.get();
  const h = s.history.filter((e) => e.slices.disasm || e.slices.regs);
  if (!h.length) return false;
  const live = s.historyAt === null;
  const i = live ? h.length - 1 : h.findIndex((e) => e.stopId === s.historyAt);
  let j = i + dir;
  if (live && dir === -1) j = h.length - 2;
  if (live && dir === 1) return false;
  if (j >= h.length - 1 && dir === 1) { app.set({ historyAt: null }); return true; }
  if (j < 0) return true; // oldest kept stop: stay
  app.set({ historyAt: h[j].stopId });
  return true;
}
