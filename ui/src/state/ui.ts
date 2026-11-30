import { createStore } from "../lib/store";
import { defaultTheme, themes } from "../theme/motion";

export type PanelId = "regs" | "backtrace" | "disasm" | "console" | "stack" | "memory";
export type WindowKind = "memory" | "heap" | "vmmap" | "breakpoints" | "telescope" | "backtrace" | "vars" | "disasm" | "functions" | "keys" | "script" | "saves" | "binary" | "gadgets" | "watch" | "rr" | "plugin" | "plugins" | "command" | "cfg" | "inspect" | "heapmap" | "settings" | "rop" | "fmt" | "seccomp" | "notes" | "decomp";

export interface Win {
  id: string; kind: WindowKind; title: string; arg?: string; // arg: address expression for memory/telescope
  x: number; y: number; w: number; h: number; z: number; pulse: number;
  minimized?: boolean; // hidden in the Windows button (top bar); restored from the window manager
  origin?: { x: number; y: number; w: number; h: number }; // palette row it grew out of (open animation)
}

export interface UiState {
  theme: string;
  motion: "system" | "on" | "off"; // animations: follow prefers-reduced-motion, or forced
  paletteOpen: boolean;
  paletteSeed: string; // text to prefill (e.g. "zoom ")
  windows: Win[];
  focusedWindow: string | null;
  focusedPanel: PanelId;
  zoom: PanelId | null;
  centerTab: "console" | "io";
  rightTab: "memory" | "heap" | "vmmap";
  memoryExpr: string | null; // dock Memory panel address; null = follow $rsp
  toast: { text: string; tone: "ok" | "warn" | "danger"; id: number } | null;
  sizes: { left: number; right: number; bottomCenter: number; bottomRight: number; bottomLeft: number };
  // Disassembly: whole function around pc, or N lines around it (also used when there are no bounds).
  disasmMode: "function" | "near" | "graph";
  disasmLines: number;
  disasmNav: string[]; // pinned addresses (click a call target / pick a function); [] = follow pc
  keyTest: boolean; // the Keys window is open: record keys instead of acting on them
  disasmFocus: { addr: string; n: number } | null; // scroll to + flash this instruction (a variable's use, …)
  // Window manager dropdown: open, selected row, and whether it was opened by holding Ctrl
  // (Ctrl+` like Alt+Tab: releasing Ctrl switches to the selection).
  wm: { open: boolean; sel: number; hold: boolean };
  tiling: number; // timestamp of the last tile/arrange, so windows animate their geometry
}

const saved = (() => {
  try {
    return JSON.parse(localStorage.getItem("itt.ui") || "{}");
  } catch {
    return {};
  }
})();

export const ui = createStore<UiState>({
  theme: (themes as readonly string[]).includes(saved.theme) ? saved.theme : defaultTheme,
  motion: saved.motion === "on" || saved.motion === "off" ? saved.motion : "system",
  paletteOpen: false,
  paletteSeed: "",
  windows: [],
  focusedWindow: null,
  focusedPanel: "console",
  zoom: null,
  centerTab: "console",
  rightTab: "memory",
  memoryExpr: null,
  toast: null,
  sizes: { left: 330, right: 420, bottomCenter: 250, bottomRight: 300, bottomLeft: 178, ...(saved.sizes || {}) },
  disasmMode: saved.disasmMode === "near" || saved.disasmMode === "graph" ? saved.disasmMode : "function",
  disasmLines: Number.isInteger(saved.disasmLines) ? Math.max(5, Math.min(400, saved.disasmLines)) : 19,
  disasmNav: [],
  keyTest: false,
  disasmFocus: null,
  wm: { open: false, sel: 0, hold: false },
  tiling: 0,
});

ui.subscribe(() => {
  const s = ui.get();
  document.documentElement.dataset.theme = s.theme;
  try {
    localStorage.setItem("itt.ui", JSON.stringify({
      theme: s.theme, motion: s.motion, sizes: s.sizes, disasmMode: s.disasmMode, disasmLines: s.disasmLines,
      windows: s.windows.map(({ kind, x, y, w, h }) => ({ kind, x, y, w, h })),
      // Open windows come back after a reload / relaunch (not the key check: it captures keys).
      open: s.windows.filter((w) => w.kind !== "keys").map(({ kind, arg, title, minimized, x, y, w, h }) => ({ kind, arg, title, minimized, x, y, w, h })),
    }));
  } catch {
    /* private mode */
  }
});
document.documentElement.dataset.theme = ui.get().theme;

let toastId = 0;
export function toast(text: string, tone: "ok" | "warn" | "danger" = "ok") {
  const id = ++toastId;
  ui.set({ toast: { text, tone, id } });
  setTimeout(() => ui.get().toast?.id === id && ui.set({ toast: null }), 3200);
}

// ---------------------------------------------------------------- windows

const TITLES: Record<WindowKind, string> = {
  memory: "Memory", heap: "Heap", vmmap: "Vmmap", breakpoints: "Breakpoints", telescope: "Telescope", backtrace: "Backtrace",
  vars: "Variables", disasm: "Disassembly", functions: "Functions", keys: "Key check", script: "Exploit script", saves: "Save points", binary: "Binary", gadgets: "Gadgets", watch: "Watch", rr: "rr", plugin: "Plugin", plugins: "Plugins", command: "Command", cfg: "Graph", inspect: "Inspect", heapmap: "Heap map", settings: "Settings", rop: "ROP chain", fmt: "Format string", seccomp: "Seccomp", notes: "Notes", decomp: "Decompiler",
};
const SIZES: Record<WindowKind, [number, number]> = {
  memory: [560, 300], heap: [620, 420], vmmap: [600, 320], breakpoints: [460, 280], telescope: [560, 360], backtrace: [480, 260],
  vars: [720, 480], disasm: [720, 520], functions: [460, 520], keys: [520, 460], script: [640, 460], saves: [460, 260], binary: [680, 480], gadgets: [620, 480], watch: [560, 320], rr: [560, 340], plugin: [860, 560], plugins: [600, 420], command: [680, 420], cfg: [900, 640], inspect: [760, 480], heapmap: [900, 640], settings: [620, 640], rop: [640, 460], fmt: [760, 640], seccomp: [640, 600], notes: [720, 640], decomp: [720, 640],
};

const remembered: Record<string, { x: number; y: number; w: number; h: number }> = Object.fromEntries(
  ((saved.windows || []) as Win[]).map((w) => [w.kind, w]),
);

let zTop = 10;

export function openWindow(kind: WindowKind, arg?: string, origin?: Win["origin"], title?: string) {
  const s = ui.get();
  const existing = s.windows.find((w) => w.kind === kind && (w.arg ?? "") === (arg ?? ""));
  if (existing) {
    focusWindow(existing.id, true);
    return existing.id;
  }
  const [w, h] = SIZES[kind];
  const n = s.windows.length;
  const pos = remembered[kind] ?? {
    x: Math.max(40, Math.round(window.innerWidth / 2 - w / 2 + n * 28)),
    y: Math.max(70, Math.round(window.innerHeight / 3 - h / 3 + n * 28)),
    w, h,
  };
  const id = `${kind}-${Date.now().toString(36)}`;
  const name = title ?? (arg ? `${TITLES[kind]} · ${arg}` : TITLES[kind]);
  ui.set({ windows: [...s.windows, { id, kind, title: name, arg, ...pos, z: ++zTop, pulse: 0, origin }], focusedWindow: id, paletteOpen: false });
  return id;
}

export function focusWindow(id: string | null, pulse = false) {
  ui.set((s) => ({
    focusedWindow: id,
    windows: s.windows.map((w) => (w.id === id ? { ...w, minimized: false, z: ++zTop, pulse: pulse ? w.pulse + 1 : w.pulse } : w)),
  }));
}

export function closeWindow(id: string | null = ui.get().focusedWindow) {
  if (!id) return;
  ui.set((s) => {
    const windows = s.windows.filter((w) => w.id !== id);
    const top = [...windows].filter((w) => !w.minimized).sort((a, b) => b.z - a.z)[0];
    return { windows, focusedWindow: s.focusedWindow === id ? top?.id ?? null : s.focusedWindow };
  });
}

export function moveWindow(id: string, patch: Partial<Pick<Win, "x" | "y" | "w" | "h">>) {
  ui.set((s) => ({ windows: s.windows.map((w) => (w.id === id ? { ...w, ...patch } : w)) }));
  const w = ui.get().windows.find((x) => x.id === id);
  if (w) remembered[w.kind] = { x: w.x, y: w.y, w: w.w, h: w.h };
}

export function snapWindow(dir: "left" | "right" | "up" | "down") {
  const id = ui.get().focusedWindow;
  if (!id) return;
  const W = window.innerWidth, H = window.innerHeight, top = 60, bottom = 30, pad = 12;
  const half = (W - pad * 3) / 2, vh = (H - top - bottom - pad * 3) / 2;
  const rect = {
    left: { x: pad, y: top, w: half, h: H - top - bottom - pad },
    right: { x: pad * 2 + half, y: top, w: half, h: H - top - bottom - pad },
    up: { x: pad, y: top, w: W - pad * 2, h: vh },
    down: { x: pad, y: top + vh + pad, w: W - pad * 2, h: vh },
  }[dir];
  moveWindow(id, rect);
}

export function cycleWindows() {
  const s = ui.get();
  if (!s.windows.length) return;
  const i = s.windows.findIndex((w) => w.id === s.focusedWindow);
  focusWindow(s.windows[(i + 1) % s.windows.length].id);
}

// ---------------------------------------------------------------- window manager

/** Minimize (toggle) a window into the top bar's Windows button. */
export function minimizeWindow(id: string | null = ui.get().focusedWindow, on = true) {
  if (!id) return;
  ui.set((s) => {
    const windows = s.windows.map((w) => (w.id === id ? { ...w, minimized: on } : w));
    if (!on) return { windows, focusedWindow: id };
    const next = [...windows].filter((w) => !w.minimized).sort((a, b) => b.z - a.z)[0];
    return { windows, focusedWindow: s.focusedWindow === id ? next?.id ?? null : s.focusedWindow };
  });
  if (!on) focusWindow(id);
}

export function minimizeAll(on = true) {
  ui.set((s) => ({ windows: s.windows.map((w) => ({ ...w, minimized: on })), focusedWindow: on ? null : s.focusedWindow }));
}

export function closeAll() {
  ui.set({ windows: [], focusedWindow: null });
}

/** Arrange the visible windows in a grid over the dock (animated). */
export function tileWindows() {
  const vis = ui.get().windows.filter((w) => !w.minimized);
  if (!vis.length) return;
  const W = window.innerWidth, H = window.innerHeight, top = 60, bottom = 30, pad = 10;
  const cols = Math.ceil(Math.sqrt(vis.length)), rows = Math.ceil(vis.length / cols);
  const cw = (W - pad * (cols + 1)) / cols, ch = (H - top - bottom - pad * rows) / rows;
  const geom = new Map(vis.map((w, i) => [w.id, {
    x: Math.round(pad + (i % cols) * (cw + pad)), y: Math.round(top + Math.floor(i / cols) * (ch + pad)), w: Math.round(cw), h: Math.round(ch),
  }]));
  ui.set((s) => ({ tiling: Date.now(), windows: s.windows.map((w) => (geom.has(w.id) ? { ...w, ...geom.get(w.id)! } : w)) }));
  for (const [id, g] of geom) {
    const w = ui.get().windows.find((x) => x.id === id);
    if (w) remembered[w.kind] = g;
  }
}

export function openManager(hold = false, sel?: number) {
  const s = ui.get();
  const order = s.windows;
  let i = sel ?? 0;
  if (sel === undefined && hold && order.length > 1) {
    // Like Alt+Tab: start on the most recently used window other than the focused one.
    const mru = [...order].sort((a, b) => b.z - a.z).filter((w) => w.id !== s.focusedWindow || order.length === 1);
    i = Math.max(0, order.findIndex((w) => w.id === mru[0]?.id));
  } else if (sel === undefined) {
    i = Math.max(0, order.findIndex((w) => w.id === s.focusedWindow));
  }
  ui.set({ wm: { open: true, sel: i, hold }, paletteOpen: false });
}

export function closeManager() {
  ui.set((s) => ({ wm: { ...s.wm, open: false, hold: false } }));
}

/** Activate the manager's selection: restore it if minimized, focus it, close the manager. */
export function activateSelected() {
  const s = ui.get();
  const w = s.windows[s.wm.sel];
  closeManager();
  if (w) {
    focusWindow(w.id, true);
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-window-id="${w.id}"] .win-body`)?.focus({ preventScroll: true }));
  }
}

// Windows that were open at the last reload come back (positions included).
const restoredOpen = ((saved.open || []) as Partial<Win>[]).filter((w) => w.kind && w.kind in TITLES);
if (restoredOpen.length) {
  ui.set({
    windows: restoredOpen.map((w, i) => ({
      id: `${w.kind}-r${i}`, kind: w.kind as WindowKind, arg: w.arg, title: w.title ?? (w.arg ? `${TITLES[w.kind as WindowKind]} · ${w.arg}` : TITLES[w.kind as WindowKind]),
      x: w.x ?? 80, y: w.y ?? 80, w: w.w ?? SIZES[w.kind as WindowKind][0], h: w.h ?? SIZES[w.kind as WindowKind][1],
      z: ++zTop, pulse: 0, minimized: !!w.minimized,
    })),
  });
}

// ---------------------------------------------------------------- disassembly navigation

/** Show `addr`'s function in the Disassembly panel (pinned; Esc goes back). */
export function showCode(addr: string) {
  ui.set((s) => ({ disasmNav: s.disasmNav[s.disasmNav.length - 1] === addr ? s.disasmNav : [...s.disasmNav, addr].slice(-32) }));
}

/** Show the instruction at `addr` in Disassembly (its function, scrolled to it, flashed). */
export function focusCode(addr: string) {
  showCode(addr);
  ui.set((s) => ({ disasmFocus: { addr, n: (s.disasmFocus?.n ?? 0) + 1 } }));
}

export function codeBack(): boolean {
  const n = ui.get().disasmNav;
  if (!n.length) return false;
  ui.set({ disasmNav: n.slice(0, -1) });
  return true;
}
