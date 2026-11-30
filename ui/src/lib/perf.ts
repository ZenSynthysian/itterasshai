// Measures "stop → painted panels" (target: one 16 ms frame) for real, instead of asserting it:
// total  = inferior.state(stopped) received → next frame after regs+disasm+stack for that stop are in the store
// render = last of those three slices received → next frame (our own React/paint cost)
// Samples are exposed on window.__ittPerf for the e2e tests and the report.

import { app } from "../state/app";
import { createStore } from "./store";

export interface Sample { stopId: number; total: number; render: number }
export const perf = createStore<{ last: Sample | null; samples: Sample[] }>({ last: null, samples: [] });

const NEEDED = ["regs", "disasm", "stack"];

export function installPerf() {
  let stopAt = 0, lastSliceAt = 0, measured = -1, seenStop = 0;
  app.subscribe(() => {
    const s = app.get();
    if (s.state === "stopped" && s.stopId !== seenStop) {
      seenStop = s.stopId;
      stopAt = performance.now();
    }
    if (s.stopId === measured || s.state !== "stopped" || !stopAt) return;
    if (!NEEDED.every((n) => s.meta[n]?.stopId === s.stopId)) return;
    measured = s.stopId;
    lastSliceAt = performance.now();
    const t0 = stopAt, t1 = lastSliceAt, id = s.stopId;
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const now = performance.now();
      const sample = { stopId: id, total: now - t0, render: now - t1 };
      const samples = [...perf.get().samples.slice(-199), sample];
      perf.set({ last: sample, samples });
      (window as unknown as { __ittPerf: Sample[] }).__ittPerf = samples;
    }));
  });
}
