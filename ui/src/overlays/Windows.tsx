import { AnimatePresence, motion, useAnimationControls } from "motion/react";
import { useEffect, useRef, useState } from "react";
import { useStore } from "../lib/store";
import {
  activateSelected, closeAll, closeManager, closeWindow, focusWindow, minimizeAll, minimizeWindow, moveWindow, openManager, tileWindows, ui, type Win,
} from "../state/ui";
import { Icon } from "../components/Icons";
import { easing, spring } from "../theme/motion";
import { CloseButton } from "../components/common";
import { BacktraceList, DisasmWindow } from "../panels/core";
import { BreakpointsView, HeapView, HexView, TelescopeView, VmmapView } from "../panels/data";
import { FunctionsView, KeyCheckView, VarsView } from "../panels/vars";
import { SavesList, ScriptView } from "../panels/exploit";
import { BinaryView, GadgetsView, WatchView } from "../panels/recon";
import { RrView } from "../panels/rr";
import { CommandWindow, PluginWindow, PluginsView } from "../panels/plugins";
import { InspectView } from "../panels/InspectView";
import { HeapMapView } from "../panels/HeapMap";
import { RopView } from "../panels/RopView";
import { lazy, Suspense } from "react";

const SettingsView = lazy(() => import("../panels/Settings").then((m) => ({ default: m.SettingsView })));
const FmtView = lazy(() => import("../panels/FmtView").then((m) => ({ default: m.FmtView })));
const SeccompView = lazy(() => import("../panels/SeccompView").then((m) => ({ default: m.SeccompView })));
const NotesView = lazy(() => import("../panels/NotesView").then((m) => ({ default: m.NotesView })));
const DecompView = lazy(() => import("../panels/DecompView").then((m) => ({ default: m.DecompView })));
const CfgView = lazy(() => import("../panels/CfgView").then((m) => ({ default: m.CfgView })));

// Windows opened now and then are loaded on first use (smaller first load).
function Body({ w }: { w: Win }) {
  return <Suspense fallback={<div className="empty">Loading…</div>}><BodyInner w={w} /></Suspense>;
}

function BodyInner({ w }: { w: Win }) {
  switch (w.kind) {
    case "memory": return <HexView expr={w.arg ?? "$rsp"} rows={Math.max(8, Math.floor((w.h - 80) / 19))} editableAddr={false} />;
    case "heap": return <HeapView />;
    case "vmmap": return <VmmapView />;
    case "breakpoints": return <BreakpointsView />;
    case "telescope": return <TelescopeView expr={w.arg ?? "$rsp"} />;
    case "backtrace": return <BacktraceList />;
    case "vars": return <VarsView />;
    case "disasm": return <DisasmWindow expr={w.arg ?? "$pc"} />;
    case "functions": return <FunctionsView />;
    case "keys": return <KeyCheckView />;
    case "script": return <ScriptView />;
    case "saves": return <SavesList />;
    case "binary": return <BinaryView />;
    case "gadgets": return <GadgetsView />;
    case "watch": return <WatchView />;
    case "rr": return <RrView />;
    case "plugin": return <PluginWindow view={w.arg ?? ""} />;
    case "plugins": return <PluginsView />;
    case "command": return <CommandWindow command={w.arg ?? ""} />;
    case "inspect": return <InspectView arg={w.arg ?? ""} />;
    case "heapmap": return <HeapMapView />;
    case "settings": return <SettingsView />;
    case "rop": return <RopView />;
    case "fmt": return <FmtView />;
    case "seccomp": return <SeccompView />;
    case "notes": return <NotesView />;
    case "decomp": return <DecompView arg={w.arg ?? undefined} />;
    case "cfg": return <Suspense fallback={<div className="empty">Loading the graph…</div>}><CfgView addr={w.arg ?? null} scope={`win:${w.arg ?? "pc"}`} /></Suspense>;
  }
}

function FloatingWindow({ w, index, focused }: { w: Win; index: number; focused: boolean }) {
  const controls = useAnimationControls();
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    void controls.start({ scale: [1, 1.025, 1], transition: { duration: 0.28, ease: easing.out } });
  }, [w.pulse, controls]);

  const drag = (e: React.PointerEvent, mode: "move" | "resize") => {
    e.preventDefault();
    focusWindow(w.id);
    const sx = e.clientX, sy = e.clientY, start = { ...w };
    const onMove = (ev: PointerEvent) => {
      const dx = ev.clientX - sx, dy = ev.clientY - sy;
      if (mode === "move") moveWindow(w.id, { x: Math.max(0, start.x + dx), y: Math.max(52, start.y + dy) });
      else moveWindow(w.id, { w: Math.max(280, start.w + dx), h: Math.max(160, start.h + dy) });
    };
    const onUp = () => { window.removeEventListener("pointermove", onMove); window.removeEventListener("pointerup", onUp); };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const o = w.origin;
  const initial = o
    ? { opacity: 0, x: o.x - w.x, y: o.y - w.y, scaleX: o.w / w.w, scaleY: o.h / w.h }
    : { opacity: 0, scale: 0.96, y: 8 };
  // Minimized: shrink into the top bar's Windows button; restored: grow back out of it.
  const btn = document.querySelector("[data-testid=wm-button]")?.getBoundingClientRect();
  const toButton = btn
    ? { opacity: 0, x: btn.left + btn.width / 2 - w.x - w.w * 0.04, y: btn.top + btn.height / 2 - w.y - w.h * 0.04, scaleX: 0.08, scaleY: 0.08 }
    : { opacity: 0, scale: 0.9, y: -30 };
  const [bodyOn, setBodyOn] = useState(!w.minimized);
  useEffect(() => { if (!w.minimized) setBodyOn(true); }, [w.minimized]);
  const recentTile = Date.now() - useStore(ui, (s) => s.tiling) < 600;
  return (
    <motion.div className={`win ${focused ? "focused" : ""} ${w.minimized ? "minimized" : ""} ${recentTile ? "geom-anim" : ""}`}
      data-window={w.kind} data-window-id={w.id} data-testid={`window-${w.kind}`}
      role="dialog" aria-label={w.title} aria-hidden={w.minimized || undefined}
      style={{ left: w.x, top: w.y, width: w.w, height: w.h, zIndex: 200 + w.z, transformOrigin: "0 0", pointerEvents: w.minimized ? "none" : undefined,
        visibility: w.minimized && !bodyOn ? "hidden" : undefined }}
      initial={w.minimized ? toButton : initial}
      animate={w.minimized ? toButton : { opacity: 1, x: 0, y: 0, scaleX: 1, scaleY: 1, scale: 1 }}
      onAnimationComplete={() => { if (w.minimized) setBodyOn(false); }}
      exit={{ opacity: 0, scale: 0.92, y: 40, transition: { duration: 0.16, ease: easing.in } }}
      transition={w.minimized ? { duration: 0.22, ease: easing.in } : spring.window} onPointerDown={() => !focused && focusWindow(w.id)}>
      <motion.div animate={controls} style={{ display: "flex", flexDirection: "column", height: "100%" }}>
        <div className="win-title" onPointerDown={(e) => drag(e, "move")} onDoubleClick={() => tileOrMax(w)}>
          <span className="wdot" />
          <span className="t">{w.title}</span>
          <span className="key">Alt {index + 1}</span>
          <span className="spacer" />
          <button className="iconbtn" aria-label={`Minimize ${w.title}`} title="Minimize (Alt M)" data-testid="win-minimize"
            onPointerDown={(e) => e.stopPropagation()} onClick={() => minimizeWindow(w.id)}><Icon name="minimize" size={14} /></button>
          <CloseButton onClick={() => closeWindow(w.id)} label={`Close ${w.title} (Alt W)`} />
        </div>
        <div className="win-body" tabIndex={-1}>
          {bodyOn && <Body w={w} />}
        </div>
      </motion.div>
      <div className="win-resize" onPointerDown={(e) => drag(e, "resize")} />
    </motion.div>
  );
}

/** Double-click a title bar: fill the dock area, or go back to the previous size. */
const before = new Map<string, Pick<Win, "x" | "y" | "w" | "h">>();
function tileOrMax(w: Win) {
  const prev = before.get(w.id);
  if (prev) {
    before.delete(w.id);
    ui.set({ tiling: Date.now() });
    return moveWindow(w.id, prev);
  }
  before.set(w.id, { x: w.x, y: w.y, w: w.w, h: w.h });
  ui.set({ tiling: Date.now() });
  moveWindow(w.id, { x: 10, y: 60, w: window.innerWidth - 20, h: window.innerHeight - 100 });
}

export function WindowLayer() {
  const windows = useStore(ui, (s) => s.windows);
  const focused = useStore(ui, (s) => s.focusedWindow);
  return (
    <>
      <AnimatePresence>
        {windows.map((w, i) => <FloatingWindow key={w.id} w={w} index={i} focused={w.id === focused} />)}
      </AnimatePresence>
      <WindowManager />
    </>
  );
}

// ---------------------------------------------------------------- window manager (top bar)

const KIND_HINT: Record<string, string> = {
  memory: "hex", heap: "chunks · bins", vmmap: "maps", breakpoints: "list", telescope: "chains", backtrace: "frames",
  vars: "frame · globals", disasm: "function", functions: "symbols", keys: "shortcuts", script: "exploit", saves: "checkpoints",
  binary: "checksec · GOT · libc", gadgets: "ROP", watch: "expressions", rr: "record · replay", plugin: "plugin view", plugins: "status", command: "pinned command", cfg: "control flow", inspect: "struct · array", heapmap: "chunks · bins", settings: "preferences", rop: "chain on the stack", fmt: "printf bugs", seccomp: "syscall filter", notes: "notes · writeup", decomp: "pseudo-C",
};

export function WindowsButton() {
  const n = useStore(ui, (s) => s.windows.length);
  const mins = useStore(ui, (s) => s.windows.filter((w) => w.minimized).length);
  const open = useStore(ui, (s) => s.wm.open);
  return (
    <button className={`wmbtn ${open ? "on" : ""}`} data-testid="wm-button" aria-haspopup="menu" aria-expanded={open}
      title="Windows (Alt 0) · Ctrl ` switches like Alt+Tab" onClick={() => (open ? closeManager() : openManager())}>
      <Icon name="windows" />
      {n > 0 && <span className="n">{n}</span>}
      {mins > 0 && <span className="mindot" title={`${mins} minimized`} />}
    </button>
  );
}

function WindowManager() {
  const wm = useStore(ui, (s) => s.wm);
  const windows = useStore(ui, (s) => s.windows);
  const focused = useStore(ui, (s) => s.focusedWindow);
  const btn = wm.open ? document.querySelector("[data-testid=wm-button]")?.getBoundingClientRect() : null;
  const right = btn ? Math.max(8, window.innerWidth - btn.right) : 12;
  return (
    <AnimatePresence>
      {wm.open && (
        <>
          <motion.div key="wm-scrim" className="wm-scrim" onClick={closeManager} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} />
          <motion.div key="wm" className="wm" role="menu" data-testid="window-manager" style={{ right, top: (btn?.bottom ?? 48) + 6 }}
            initial={{ opacity: 0, y: -6, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -4, scale: 0.98, transition: { duration: 0.09, ease: easing.in } }}
            transition={{ duration: 0.14, ease: easing.out }}>
            <div className="wm-head">
              <b>Windows</b><span className="c-muted">{windows.length} open{windows.some((w) => w.minimized) ? ` · ${windows.filter((w) => w.minimized).length} minimized` : ""}</span>
              <span className="spacer" />
              <button className="iconbtn" title="Tile visible windows (T)" aria-label="Tile windows" onClick={() => { tileWindows(); closeManager(); }}><Icon name="tile" size={14} /></button>
            </div>
            {windows.length === 0 && <div className="empty">No windows. Ctrl+K opens one: Variables, Exploit script, Heap, Functions…</div>}
            {windows.map((w, i) => (
              <div key={w.id} role="menuitem" className={`wm-row ${i === wm.sel ? "sel" : ""} ${w.minimized ? "min" : ""} ${w.id === focused ? "cur" : ""}`}
                data-wm-row={w.kind} onMouseMove={() => wm.sel !== i && ui.set({ wm: { ...wm, sel: i } })}
                onClick={() => { ui.set({ wm: { ...wm, sel: i } }); activateSelected(); }}>
                <span className="key">{i < 9 ? i + 1 : ""}</span>
                <span className="t">{w.title}</span>
                <span className="d">{w.minimized ? "minimized" : w.id === focused ? "focused" : KIND_HINT[w.kind] ?? ""}</span>
                <button className="iconbtn" title={w.minimized ? "Restore" : "Minimize (M)"} aria-label={`${w.minimized ? "Restore" : "Minimize"} ${w.title}`}
                  onClick={(e) => { e.stopPropagation(); minimizeWindow(w.id, !w.minimized); }}>
                  <Icon name={w.minimized ? "windows" : "minimize"} size={13} /></button>
                <button className="iconbtn" title="Close (W)" aria-label={`Close ${w.title}`} onClick={(e) => { e.stopPropagation(); closeWindow(w.id); }}>
                  <Icon name="close" size={13} /></button>
              </div>
            ))}
            {windows.length > 0 && (
              <div className="wm-actions">
                <button className="tbtn" onClick={() => minimizeAll(!windows.every((w) => w.minimized))}>
                  {windows.every((w) => w.minimized) ? "Restore all" : "Minimize all"}</button>
                <button className="tbtn" onClick={() => { tileWindows(); closeManager(); }}>Tile</button>
                <button className="tbtn" onClick={() => { closeAll(); closeManager(); }}>Close all</button>
              </div>
            )}
            <div className="wm-foot">
              {wm.hold ? <span>release <span className="key">Ctrl</span> to switch · <span className="key">`</span> next</span>
                : <span><span className="key">↑↓</span> select <span className="key">↵</span> open <span className="key">M</span> minimize <span className="key">W</span> close <span className="key">T</span> tile <span className="key">A</span> all</span>}
            </div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
