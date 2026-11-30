// Notes per binary: your markdown notes, and a timeline the session writes by itself (crashes
// with their cyclic offset, script runs, payload warnings, seccomp filters, remote runs, save
// points). The writeup is built from both (writeup.ts).

import { app } from "../state/app";
import { bridge } from "./conn";
import { createStore } from "./store";

export interface NoteEvent { t: number; kind: string; text: string }
export const notes = createStore<{ key: string; text: string; events: NoteEvent[] }>({ key: "", text: "", events: [] });

const keyFor = () => `itt.notes:${app.get().hello?.target ?? app.get().hello?.file ?? "default"}`;

function save() {
  const s = notes.get();
  if (!s.key) return;
  try { localStorage.setItem(s.key, JSON.stringify({ text: s.text, events: s.events })); } catch { /* private mode */ }
}

function ensureLoaded() {
  const k = keyFor();
  if (notes.get().key === k) return;
  let saved: { text?: string; events?: NoteEvent[] } = {};
  try { saved = JSON.parse(localStorage.getItem(k) || "{}"); } catch { /* ignore */ }
  notes.set({ key: k, text: saved.text ?? "", events: saved.events ?? [] });
}

export function setNotes(text: string) { ensureLoaded(); notes.set({ text }); save(); }

export function recordEvent(kind: string, text: string) {
  ensureLoaded();
  const ev = notes.get().events;
  const last = ev[ev.length - 1];
  if (last && last.kind === kind && last.text === text) return; // the same thing again (a replay)
  notes.set({ events: [...ev, { t: Date.now(), kind, text }].slice(-200) });
  save();
}

export function clearEvents() { ensureLoaded(); notes.set({ events: [] }); save(); }
export function removeEvent(t: number) { ensureLoaded(); notes.set((s) => ({ events: s.events.filter((e) => e.t !== t) })); save(); }

// ---------------------------------------------------------------- what the session records

let lastCrashStop = -1;
let saves = -1;
app.subscribe(() => {
  const s = app.get();
  if (!s.hello?.target && !s.hello?.file) return;
  ensureLoaded();
  const crash = s.slices.crash as { signal: string; pc: string; sym: string | null; summary?: { what: string; offset: number } | null } | null | undefined;
  if (crash && s.state === "stopped" && s.stopId !== lastCrashStop) {
    lastCrashStop = s.stopId;
    recordEvent("crash", `${crash.signal} at ${crash.pc}${crash.sym ? ` <${crash.sym}>` : ""}${crash.summary ? `: ${crash.summary.what} at cyclic offset ${crash.summary.offset}` : ""}`);
  }
});

bridge.onNote((method, p) => {
  if (method === "script.progress" && p.status === "done") recordEvent("script", p.ok ? "exploit script ran to the end" : `exploit script stopped: ${p.error ?? "error"}`);
  else if (method === "payload.note" && p.severity === "warn") recordEvent("payload", `${p.where}: ${p.message}${p.line ? ` (script line ${p.line})` : ""}`);
  else if (method === "seccomp.filter") recordEvent("seccomp", `seccomp filter installed via ${p.via}() (${p.insns} BPF instructions)`);
  else if (method === "remote.progress" && p.status === "done") recordEvent("remote", p.ok ? "script ran against the real target" : `remote run stopped: ${p.error ?? "error"}`);
  else if (method === "cp.changed") {
    const n = (p.saves ?? []).length;
    if (saves >= 0 && n > saves) recordEvent("save", `save point at ${p.saves[n - 1].sym ?? p.saves[n - 1].pc}`);
    saves = n;
  }
});
