// Global keyboard map. Installed in the *capture* phase on window, so it runs
// before xterm.js (which listens on its own textarea) and can preventDefault browser defaults.
//
// Browser limits (see docs/keyboard.md): Ctrl+W/Ctrl+T/Ctrl+N cannot be intercepted by a page in
// Chrome, so "close window" is Alt+W here (Ctrl+W is kept for a future desktop wrapper and works
// only where the browser lets it through). Alt+1..9 may switch browser tabs on some setups.

import { app, historyStep } from "../state/app";
import {
  activateSelected, closeManager, closeWindow, codeBack, focusWindow, minimizeAll, minimizeWindow, openManager, snapWindow, tileWindows, ui, type PanelId,
} from "../state/ui";
import { run, type Action } from "./actions";
import { consoleLink } from "./conn";
import { restoreSave, savePoint } from "./exploit";

export const FKEYS: Record<string, Action> = {
  F5: "continue", "Shift+F5": "restart", F6: "pause", F7: "step", "Shift+F7": "finish", F8: "next",
  F10: "nexti", "Shift+F10": "stepi",
  // Reverse (needs recording): the same keys with Ctrl.
  "Ctrl+F5": "rcontinue", "Ctrl+F7": "rstep", "Ctrl+Shift+F7": "rfinish", "Ctrl+F8": "rnext",
  "Ctrl+F10": "rnexti", "Ctrl+Shift+F10": "rstepi",
};

/** Every app shortcut, for the Key check window (does the browser let it through?). */
export const SHORTCUTS: [string, string][] = [
  ["Ctrl+K", "palette"], ["F5", "start / continue"], ["Shift+F5", "restart"], ["F6", "pause"],
  ["F7", "step into"], ["Shift+F7", "step out"], ["F8", "step over"], ["F10", "next instruction"],
  ["Shift+F10", "step instruction"], ["Ctrl+F5", "reverse continue"], ["Ctrl+F7", "reverse step"],
  ["Ctrl+Shift+F7", "reverse finish"], ["Ctrl+F8", "reverse next"], ["Ctrl+F10", "reverse next ins"],
  ["Ctrl+Shift+F10", "reverse step ins"], ["Alt+[", "older stop (history)"], ["Alt+]", "newer stop"],
  ["Alt+ArrowLeft", "focus panel left"], ["Alt+ArrowRight", "focus panel right"], ["Alt+ArrowUp", "focus panel up"],
  ["Alt+ArrowDown", "focus panel down"], ["Alt+H", "focus left (vim)"], ["Alt+J", "focus down"], ["Alt+K", "focus up"],
  ["Alt+L", "focus right"], ["Alt+Z", "zoom panel"], ["Alt+W", "close window"], ["Ctrl+`", "next window"],
  [" ", "graph ⇄ listing (Disassembly)"], ["Alt+S", "save point"], ["Alt+R", "back to save point"], ["Alt+M", "minimize window"], ["Alt+0", "window manager"],
  ["Alt+1", "window 1"], ["Alt+2", "window 2"], ["Ctrl+Shift+ArrowLeft", "snap window left"], ["Escape", "back / unzoom / live"],
];

const FOCUS_DIRS: Record<string, "left" | "right" | "up" | "down"> = {
  "Alt+ArrowLeft": "left", "Alt+ArrowRight": "right", "Alt+ArrowUp": "up", "Alt+ArrowDown": "down",
  "Alt+H": "left", "Alt+L": "right", "Alt+K": "up", "Alt+J": "down",
};

let keyProbe: ((combo: string) => void) | null = null;
export function setKeyProbe(fn: ((combo: string) => void) | null) {
  keyProbe = fn;
}

function combo(e: KeyboardEvent): string {
  const parts = [];
  if (e.ctrlKey) parts.push("Ctrl");
  if (e.altKey) parts.push("Alt");
  if (e.shiftKey) parts.push("Shift");
  let key = e.key.length === 1 ? e.key.toUpperCase() : e.key;
  if (e.code.startsWith("Digit")) key = e.code.slice(5);
  if (e.code === "Backquote") key = "`";
  parts.push(key);
  return parts.join("+");
}

let lastCtrlK = 0;

function consoleFocused(): boolean {
  return !!document.activeElement?.closest("[data-console]");
}

export function handleKey(e: KeyboardEvent): boolean {
  const k = combo(e);
  const s = ui.get();
  if (s.keyTest && keyProbe && !["Control", "Alt", "Shift", "Meta"].includes(e.key)) {
    keyProbe(k);
    // Key check window: record instead of acting, except the keys that close it.
    if (k !== "Alt+W" && k !== "Escape" && k !== "Ctrl+K") return SHORTCUTS.some(([c]) => c === k) || /^Alt\+\d$/.test(k);
  }

  if (k === "Ctrl+K") {
    const now = performance.now();
    if (s.paletteOpen && now - lastCtrlK < 450 && consoleFocused()) {
      // Double Ctrl+K: give readline its kill-line back.
      ui.set({ paletteOpen: false });
      consoleLink.send("\x0b");
    } else {
      ui.set({ paletteOpen: !s.paletteOpen, paletteSeed: "", wm: { ...s.wm, open: false, hold: false } });
    }
    lastCtrlK = now;
    return true;
  }
  if (s.paletteOpen) {
    // The palette handles its own keys, but Esc must close it even if focus wandered off its input.
    if (k === "Escape") { ui.set({ paletteOpen: false }); return true; }
    return false;
  }
  if (s.wm.open && managerKey(e, k)) return true;

  if (k === "Escape") {
    // In the code editor, Esc first closes its own popups (completions, signature, search).
    const inEditor = (e.target as HTMLElement | null)?.closest?.(".cm-editor");
    if (inEditor && document.querySelector(".cm-tooltip-autocomplete, .cm-tooltip.cm-sig, .cm-panel.cm-search")) return false;
    if (s.zoom) ui.set({ zoom: null });
    else if (app.get().historyAt !== null) app.set({ historyAt: null });
    else if (s.disasmNav.length && (s.focusedPanel === "disasm" || !s.focusedWindow)) codeBack();
    else if (s.focusedWindow) {
      focusWindow(null);
      (document.querySelector("[data-console] textarea") as HTMLElement | null)?.focus();
    } else return false;
    return true;
  }
  if (FKEYS[k]) {
    void run(FKEYS[k]);
    return true;
  }
  if (k === " " && !e.ctrlKey && !e.altKey) {
    // Space in the Disassembly panel: graph ⇄ listing (like IDA).
    const t = e.target as HTMLElement | null;
    if (t?.closest?.("[data-panel=disasm]") && !t.closest("input, textarea, .cm-editor, [data-console]")) {
      ui.set((st) => ({ disasmMode: st.disasmMode === "graph" ? "function" : "graph" }));
      return true;
    }
    return false;
  }
  if (k === "Alt+S") {
    void savePoint();
    return true;
  }
  if (k === "Alt+R") {
    void restoreSave();
    return true;
  }
  if (k === "Alt+[" || k === "Alt+]") {
    historyStep(k === "Alt+[" ? -1 : 1);
    return true;
  }
  if (FOCUS_DIRS[k]) {
    moveFocus(FOCUS_DIRS[k]);
    return true;
  }
  if (k === "Alt+Z") {
    const target = s.focusedPanel;
    ui.set({ zoom: s.zoom ? null : target });
    return true;
  }
  if (k === "Alt+W" || k === "Ctrl+W") {
    if (!s.focusedWindow) return k === "Ctrl+W" ? false : true;
    closeWindow();
    return true;
  }
  if (k === "Ctrl+`" || k === "Ctrl+Shift+`" || k === "Ctrl+Shift+~") {
    // Like Alt+Tab: opens the manager on the previous window; ` again moves on; releasing Ctrl switches.
    if (!s.windows.length) return true;
    openManager(true);
    return true;
  }
  if (k === "Alt+0") {
    openManager(false);
    return true;
  }
  if (k === "Alt+M") {
    if (s.focusedWindow) minimizeWindow(s.focusedWindow);
    return true;
  }
  const alt = /^Alt\+([1-9])$/.exec(k);
  if (alt) {
    const w = s.windows[Number(alt[1]) - 1];
    if (w) focusWindow(w.id, !!w.minimized); // also restores a minimized window
    return !!w;
  }
  const snap = /^Ctrl\+Shift\+Arrow(Left|Right|Up|Down)$/.exec(k);
  if (snap && s.focusedWindow) {
    snapWindow(snap[1].toLowerCase() as "left" | "right" | "up" | "down");
    return true;
  }
  return false;
}

/** Keys while the window manager is open. Returns true when handled. */
function managerKey(e: KeyboardEvent, k: string): boolean {
  const s = ui.get();
  const n = s.windows.length;
  const sel = (i: number) => ui.set({ wm: { ...s.wm, sel: n ? (i + n) % n : 0 } });
  const cur = s.windows[s.wm.sel];
  if (k === "Ctrl+`" || k === "`") { sel(s.wm.sel + 1); return true; }
  if (k === "Ctrl+Shift+`" || k === "Ctrl+Shift+~" || k === "Shift+~") { sel(s.wm.sel - 1); return true; }
  switch (e.key) {
    case "ArrowDown": case "Tab": sel(s.wm.sel + (e.shiftKey && e.key === "Tab" ? -1 : 1)); return true;
    case "ArrowUp": sel(s.wm.sel - 1); return true;
    case "Home": sel(0); return true;
    case "End": sel(n - 1); return true;
    case "Enter": case " ": activateSelected(); return true;
    case "Escape": closeManager(); return true;
  }
  if (e.ctrlKey || e.altKey || e.metaKey) return k === "Alt+0" ? (closeManager(), true) : false;
  const key = e.key.toLowerCase();
  if (/^[1-9]$/.test(key) && Number(key) <= n) { ui.set({ wm: { ...s.wm, sel: Number(key) - 1 } }); activateSelected(); return true; }
  if (key === "m" && cur) { minimizeWindow(cur.id, !cur.minimized); return true; }
  if ((key === "w" || key === "x" || e.key === "Delete") && cur) {
    closeWindow(cur.id);
    sel(Math.min(s.wm.sel, n - 2));
    if (n <= 1) closeManager();
    return true;
  }
  if (key === "t") { tileWindows(); closeManager(); return true; }
  if (key === "a") { minimizeAll(!s.windows.every((w) => w.minimized)); return true; }
  return true; // swallow other keys while the menu is open
}

export function installKeys() {
  window.addEventListener(
    "keydown",
    (e) => {
      if (handleKey(e)) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    },
    { capture: true },
  );
  // Ctrl+` held open the manager: releasing Ctrl switches to the selected window.
  window.addEventListener(
    "keyup",
    (e) => {
      const s = ui.get();
      if (e.key === "Control" && s.wm.open && s.wm.hold) activateSelected();
    },
    { capture: true },
  );
  window.addEventListener("blur", () => { if (ui.get().wm.hold) closeManager(); });
}

/** For xterm.attachCustomKeyEventHandler: return false for keys the app owns. */
export function xtermShouldHandle(e: KeyboardEvent): boolean {
  if (e.type !== "keydown") return true;
  const k = combo(e);
  return !(k === "Ctrl+K" || FKEYS[k] || FOCUS_DIRS[k] || k === "Alt+[" || k === "Alt+]" || k === "Alt+S" || k === "Alt+R" || k === "Alt+Z" || k === "Alt+W" ||
    k === "Ctrl+`" || k === "Alt+0" || k === "Alt+M" || /^Alt\+[1-9]$/.test(k) || ui.get().keyTest || ui.get().wm.open ||
    (k === "Escape" && (ui.get().zoom || ui.get().focusedWindow || app.get().historyAt !== null)));
}

// ---------------------------------------------------------------- i3-style focus movement

interface Target { el: HTMLElement; rect: DOMRect; panel?: PanelId; win?: string }

function targets(): Target[] {
  const out: Target[] = [];
  for (const el of document.querySelectorAll<HTMLElement>("[data-panel]")) {
    if (el.closest("[data-window]") || el.closest(".slot-hidden")) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) out.push({ el, rect, panel: el.dataset.panel as PanelId });
  }
  for (const w of ui.get().windows) {
    if (w.minimized) continue;
    const el = document.querySelector<HTMLElement>(`[data-window-id="${w.id}"]`);
    if (el) out.push({ el, rect: el.getBoundingClientRect(), win: w.id });
  }
  return out;
}

/** Focus the nearest panel or floating window in a direction (Alt+Arrows / Alt+HJKL). */
export function moveFocus(dir: "left" | "right" | "up" | "down") {
  const s = ui.get();
  const all = targets();
  const cur = all.find((t) => (s.focusedWindow ? t.win === s.focusedWindow : !t.win && t.panel === s.focusedPanel)) ?? all[0];
  if (!cur) return;
  const cx = cur.rect.left + cur.rect.width / 2, cy = cur.rect.top + cur.rect.height / 2;
  let best: Target | null = null, bestScore = Infinity;
  for (const t of all) {
    if (t === cur) continue;
    const tx = t.rect.left + t.rect.width / 2, ty = t.rect.top + t.rect.height / 2;
    const dx = tx - cx, dy = ty - cy;
    const main = dir === "left" ? -dx : dir === "right" ? dx : dir === "up" ? -dy : dy;
    const side = dir === "left" || dir === "right" ? Math.abs(dy) : Math.abs(dx);
    if (main <= 8) continue;
    // Prefer targets that overlap on the other axis (a real neighbour), then the closest.
    const overlap = dir === "left" || dir === "right"
      ? Math.min(cur.rect.bottom, t.rect.bottom) - Math.max(cur.rect.top, t.rect.top)
      : Math.min(cur.rect.right, t.rect.right) - Math.max(cur.rect.left, t.rect.left);
    const score = main + side * 2 - (overlap > 0 ? 10000 : 0) + (t.win ? -0.5 : 0);
    if (score < bestScore) { bestScore = score; best = t; }
  }
  if (!best) return;
  focusTarget(best);
}

export function focusPanel(id: PanelId) {
  const t = targets().find((x) => x.panel === id && !x.win);
  if (t) focusTarget(t);
}

function focusTarget(t: Target) {
  if (t.win) {
    focusWindow(t.win);
    (t.el.querySelector<HTMLElement>(".win-body") ?? t.el).focus({ preventScroll: true });
  } else {
    ui.set({ focusedPanel: t.panel!, focusedWindow: null });
    if (t.panel === "console") {
      // The visible terminal of the Console / Program I/O tabs.
      const term = [...t.el.querySelectorAll<HTMLElement>(".xterm-helper-textarea")].find((x) => x.offsetParent !== null);
      (term ?? t.el).focus({ preventScroll: true });
    } else {
      (t.el.querySelector<HTMLElement>(".pbody") ?? t.el).focus({ preventScroll: true });
    }
  }
  t.el.dataset.pulse = String(Number(t.el.dataset.pulse ?? 0) + 1);
  t.el.classList.remove("focus-pulse");
  void t.el.offsetWidth; // restart the animation
  t.el.classList.add("focus-pulse");
}

// Track which dock panel the user is in (for Alt+Z).
export function trackPanelFocus() {
  document.addEventListener("focusin", (e) => {
    const el = (e.target as HTMLElement).closest("[data-panel]") as HTMLElement | null;
    if (el && !el.closest("[data-window]")) ui.set({ focusedPanel: el.dataset.panel as never });
  });
  document.addEventListener("pointerdown", (e) => {
    const el = (e.target as HTMLElement).closest("[data-panel]") as HTMLElement | null;
    if (el && !(e.target as HTMLElement).closest("[data-window]")) ui.set({ focusedPanel: el.dataset.panel as never, focusedWindow: null });
  });
}
