import { describe, expect, it } from "vitest";
import { app, applyNote, historyStep, sliceAt, HISTORY, type AppState } from "./app";

const base = (): AppState => ({ ...app.get(), stopId: 0, slices: {}, meta: {}, stopTimes: [], history: [], historyAt: null });
const upd = (stop_id: number, slice: string, data: unknown) =>
  ({ method: "state.update", params: { stop_id, slice, data, ms: 1, slow: false } });

describe("applyNote", () => {
  it("drops updates older than the current stop", () => {
    let s = base();
    s = { ...s, ...applyNote(s, upd(5, "regs", { a: 1 }))! };
    expect(s.stopId).toBe(5);
    expect(applyNote(s, upd(4, "heap", { slow: true }))).toBeNull();
    s = { ...s, ...applyNote(s, upd(5, "stack", { b: 2 }))! };
    expect(Object.keys(s.slices).sort()).toEqual(["regs", "stack"]);
  });

  it("detects rapid stepping (> threshold stops per second)", () => {
    let s = base();
    for (let i = 1; i <= 5; i++) {
      s = { ...s, ...applyNote(s, { method: "inferior.state", params: { state: "stopped", stop_id: i } }, 1000 + i * 100)! };
    }
    expect(s.rapid).toBe(true);
    s = { ...s, ...applyNote(s, { method: "inferior.state", params: { state: "stopped", stop_id: 6 } }, 5000)! };
    expect(s.rapid).toBe(false);
  });

  it("records slice errors without touching data", () => {
    const s = base();
    const p = applyNote(s, { method: "state.error", params: { stop_id: 1, slice: "heap", ms: 2, error: "boom" } })!;
    expect(p.meta!.heap.error).toBe("boom");
    expect(p.slices).toBeUndefined();
  });
});

describe("stop history", () => {
  const stop = (s: AppState, id: number) => ({ ...s, ...applyNote(s, { method: "inferior.state", params: { state: "stopped", stop_id: id } })! });
  const add = (s: AppState, id: number, slice: string, data: unknown) => ({ ...s, ...applyNote(s, upd(id, slice, data))! });

  it("keeps each stop's panel slices and serves them while looking back", () => {
    let s = base();
    for (let i = 1; i <= 3; i++) { s = stop(s, i); s = add(s, i, "regs", { n: i }); s = add(s, i, "disasm", { pc: i }); s = add(s, i, "heap", { h: i }); }
    expect(s.history.map((h) => h.stopId)).toEqual([1, 2, 3]);
    expect(Object.keys(s.history[0].slices).sort()).toEqual(["disasm", "regs"]); // heap is live-only
    app.set(s);
    expect(historyStep(-1)).toBe(true);
    expect(app.get().historyAt).toBe(2);
    historyStep(-1); historyStep(-1); // stays at the oldest
    expect(app.get().historyAt).toBe(1);
    expect(sliceAt(app.get(), "regs")).toEqual({ n: 1 });
    historyStep(1); historyStep(1);
    expect(app.get().historyAt).toBe(null); // newer than the newest = live
    expect(sliceAt(app.get(), "regs")).toEqual({ n: 3 });
  });

  it("a new stop returns to live, and the history is capped", () => {
    let s: AppState = { ...base(), historyAt: 1 };
    s = stop(s, 2);
    expect(s.historyAt).toBe(null);
    for (let i = 3; i < HISTORY + 20; i++) s = add(stop(s, i), i, "regs", {});
    expect(s.history.length).toBe(HISTORY);
  });
});
