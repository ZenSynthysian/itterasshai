import { AnimatePresence, motion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { run, type Action } from "../lib/actions";
import { bridge, consoleLink } from "../lib/conn";
import { fuzzyScore } from "../lib/fuzzy";
import { useStore } from "../lib/store";
import type { AddrInfo } from "../lib/types";
import { app } from "../state/app";
import { openWindow, showCode, toast, ui, type PanelId, type WindowKind } from "../state/ui";
import { funcs, loadFunctions } from "../lib/funcs";
import { focusPanel } from "../lib/keys";
import { copyCyclic, restoreSave, savePoint, sendCyclic, xp } from "../lib/exploit";
import { addWatch } from "../panels/recon";
import { showVars } from "../panels/vars";
import { openInspect } from "../panels/InspectView";
import { plugins } from "../lib/plugins";
import { easing, themes } from "../theme/motion";
import { showInMemory } from "../components/common";
import { Icon } from "../components/Icons";

type Mode = "enter" | "shift" | "ctrl";
interface Item {
  id: string; section: string; title: string; detail?: string; hint?: string; tag?: string; mono?: boolean;
  run: (mode: Mode, rect?: DOMRect) => void; score?: number;
}

const WINDOWS: { kind: WindowKind; title: string; detail: string; words: string; cmd: (a?: string) => string; dock?: () => void }[] = [
  { kind: "memory", title: "Memory", detail: "qword hex view", words: "memory mem hexdump x", cmd: (a) => `hexdump ${a ?? "$rsp"}`,
    dock: () => ui.set({ rightTab: "memory" }) },
  { kind: "heap", title: "Heap", detail: "chunks · bins · tcache", words: "heap bins tcache chunks", cmd: () => "heap", dock: () => ui.set({ rightTab: "heap" }) },
  { kind: "vmmap", title: "Vmmap", detail: "memory mappings", words: "vmmap maps mappings", cmd: () => "vmmap", dock: () => ui.set({ rightTab: "vmmap" }) },
  { kind: "breakpoints", title: "Breakpoints", detail: "list · add · toggle", words: "breakpoints bp break", cmd: () => "info breakpoints" },
  { kind: "telescope", title: "Telescope", detail: "pointer chains at an address", words: "telescope tele", cmd: (a) => `telescope ${a ?? "$rsp"}` },
  { kind: "backtrace", title: "Backtrace", detail: "call stack", words: "backtrace bt frames", cmd: () => "bt" },
  { kind: "vars", title: "Variables", detail: "locals · args · globals · frame layout", words: "variables vars locals globals frame args", cmd: () => "info locals" },
  { kind: "functions", title: "Functions", detail: "this binary's functions + PLT", words: "functions funcs symbols fn", cmd: () => "info functions" },
  { kind: "disasm", title: "Disassembly", detail: "a function in its own window", words: "disassembly disasm disass code", cmd: (a) => `disassemble ${a ?? "$pc"}` },
  { kind: "script", title: "Exploit script", detail: "pio lines · Ctrl↵ restart + run · ⇧F5 replays", words: "script exploit payload solve replay", cmd: () => "" },
  { kind: "saves", title: "Save points", detail: "checkpoints · Alt S save · Alt R back", words: "save points checkpoints restore", cmd: () => "info checkpoints" },
  { kind: "binary", title: "Binary", detail: "checksec · GOT · libc base calculator", words: "binary checksec got plt libc leak base protections relro", cmd: () => "checksec" },
  { kind: "gadgets", title: "Gadgets", detail: "ROP gadgets in the binary or libc", words: "gadgets rop ropgadget pop ret", cmd: () => "rop" },
  { kind: "watch", title: "Watch", detail: "expressions evaluated at every stop", words: "watch expressions expr", cmd: () => "" },
  { kind: "rr", title: "rr", detail: "record a run, replay it backwards (libc too)", words: "rr record replay reverse time travel", cmd: () => "" },
  { kind: "cfg", title: "Graph", detail: "control-flow graph: blocks and branches, follows pc", words: "graph cfg flow control blocks branches jumps", cmd: (a) => `disassemble ${a ?? "$pc"}` },
  { kind: "decomp", title: "Decompiler", detail: "pseudo-C of the function at pc (r2ghidra), current line marked", words: "decompile decompiler pseudo c ghidra r2 source", cmd: () => "" },
  { kind: "notes", title: "Notes", detail: "notes per binary, the session's timeline, and a writeup (markdown + solver)", words: "notes writeup timeline journal log", cmd: () => "" },
  { kind: "seccomp", title: "Seccomp", detail: "the syscall filter the program installed: allowed / killed, ORW and bypass hints", words: "seccomp sandbox filter syscalls bpf orw", cmd: () => "" },
  { kind: "fmt", title: "Format string", detail: "printf bugs: %N$p of your input, leak table (canary, libc), %n write payloads", words: "format string printf fmt %n %p leak fmtstr", cmd: () => "" },
  { kind: "rop", title: "ROP chain", detail: "the stack read as a chain: gadgets, popped values, calls with arguments", words: "rop chain gadgets ret2libc stack pop", cmd: () => "" },
  { kind: "settings", title: "Settings", detail: "theme, motion, disassembly, heap, layout, remembered data", words: "settings preferences options config theme motion layout reset forget", cmd: () => "" },
  { kind: "heapmap", title: "Heap map", detail: "chunks to scale, free lists (safe-linking undone), problems, history", words: "heap map chunks tcache fastbin bins malloc free safe linking", cmd: () => "heap" },
  { kind: "inspect", title: "Inspect", detail: "structs and arrays as a tree · your own C types", words: "inspect struct array types value tree print", cmd: (a) => `print ${a ?? ""}` },
  { kind: "plugins", title: "Plugins", detail: "your plugins: status, errors, reload, new", words: "plugins plugin extensions reload", cmd: () => "itt plugins" },
  { kind: "keys", title: "Key check", detail: "which shortcuts does this browser pass through?", words: "keys shortcuts keyboard check test", cmd: () => "" },
];

const ACTIONS: [Action, string, string][] = [
  ["start", "Start program", "F5 · stops at main"], ["continue", "Continue", "F5"], ["next", "Step over", "F8"],
  ["step", "Step into", "F7"], ["finish", "Step out (finish)", "⇧F7"], ["nexti", "Next instruction", "F10"],
  ["stepi", "Step instruction (into anything)", "⇧F10"], ["pause", "Pause", "F6"], ["restart", "Restart", "⇧F5"],
  ["record", "Record (reverse execution on/off)", "then Ctrl+F7…"], ["rstep", "Reverse step", "Ctrl F7"],
  ["rnext", "Reverse step over", "Ctrl F8"], ["rfinish", "Reverse finish", "Ctrl ⇧F7"], ["rnexti", "Reverse next instruction", "Ctrl F10"],
  ["rstepi", "Reverse step instruction", "Ctrl ⇧F10"], ["rcontinue", "Reverse continue", "Ctrl F5"],
];
const PANELS: PanelId[] = ["disasm", "regs", "stack", "backtrace", "memory", "console"];

const looksLikeAddr = (q: string) => /^(0x[0-9a-f]+|\$\w+|[re]?[sb]p|[re]?ip|r\d+)([+-]\S+)?$/i.test(q.trim());

function useResolved(expr: string | null) {
  const [info, setInfo] = useState<AddrInfo | "err" | null>(null);
  useEffect(() => {
    if (!expr) return setInfo(null);
    let live = true;
    const t = setTimeout(() => bridge.call<AddrInfo>("addr.resolve", { expr }).then((i) => live && setInfo(i), () => live && setInfo("err")), 120);
    return () => { live = false; clearTimeout(t); };
  }, [expr]);
  return info;
}

export function Palette() {
  const open = useStore(ui, (s) => s.paletteOpen);
  // A fresh box per opening: reopening during the exit animation must not revive the old query.
  const nonce = useRef(0);
  const wasOpen = useRef(false);
  if (open && !wasOpen.current) nonce.current++;
  wasOpen.current = open;
  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div key={`scrim-${nonce.current}`} className="scrim" initial={{ opacity: 0 }} animate={{ opacity: 0.55 }}
            exit={{ opacity: 0, transition: { duration: 0.09, ease: easing.in } }}
            transition={{ duration: 0.14, ease: easing.out }} onClick={() => ui.set({ paletteOpen: false })} />
          <PaletteBox key={`box-${nonce.current}`} />
        </>
      )}
    </AnimatePresence>
  );
}

function PaletteBox() {
  const seed = useStore(ui, (s) => s.paletteSeed);
  const [q, setQ] = useState(seed);
  const [sel, setSel] = useState(0);
  const list = useRef<HTMLDivElement>(null);
  const trimmed = q.trim();
  const gotoExpr = trimmed.startsWith("@") ? trimmed.slice(1).trim() || null : looksLikeAddr(trimmed) ? trimmed : null;
  const resolved = useResolved(gotoExpr);
  const state = useStore(app, (s) => s.state);
  const fnList = useStore(funcs, (s) => s.list);
  const pluginViews = useStore(plugins, (s) => s.views);
  const cycQuery = /^cyclic\s+(?:find|-l)\s+(\S+)$/i.exec(trimmed)?.[1] ?? null;
  const [cycFound, setCycFound] = useState<number | null>(null);
  useEffect(() => {
    setCycFound(null);
    if (!cycQuery) return;
    let live = true;
    bridge.call<{ offset: number }>("cyclic.find", { value: cycQuery }).then((r) => live && setCycFound(r.offset), () => live && setCycFound(-1));
    return () => { live = false; };
  }, [cycQuery]);
  useEffect(() => { if (app.get().bridgeUp) void loadFunctions(); }, []);

  const items = useMemo<Item[]>(() => {
    const out: Item[] = [];
    const close = () => ui.set({ paletteOpen: false });
    if (trimmed.startsWith(">")) {
      const cmd = trimmed.slice(1).trim();
      if (cmd) {
        out.push({ id: "cmd", section: "RUN IN CONSOLE", title: `> ${cmd}`, detail: "pwndbg command", hint: "↵", mono: true,
          run: () => { close(); consoleLink.type(cmd); } });
        out.push({ id: "cmd-pin", section: "RUN IN CONSOLE", title: `Pin “${cmd}” as a window`, detail: "re-runs at every stop", hint: "⇧↵", mono: true,
          run: (_m, rect) => openWindow("command", cmd, rect ? { x: rect.left, y: rect.top, w: rect.width, h: rect.height } : undefined, `> ${cmd}`) });
      }
      return out;
    }
    if (trimmed.startsWith(":")) {
      const rest = trimmed.slice(1).trim();
      const settings: Item[] = [
        { id: "settings-win", section: "SETTINGS", title: "settings", detail: "all settings in a window · what's remembered for this binary", mono: true,
          run: () => { ui.set({ paletteOpen: false }); openWindow("settings"); } },
        ...themes.map((t) => ({ id: `theme-${t}`, section: "SETTINGS", title: `theme ${t}`, detail: t === ui.get().theme ? "current" : "", mono: true,
          run: () => { ui.set({ theme: t, paletteOpen: false }); } })),
        { id: "ctx-on", section: "SETTINGS", title: "context on", detail: "show pwndbg's context in the console", mono: true, run: () => { close(); consoleLink.type("itt context on"); } },
        { id: "ctx-off", section: "SETTINGS", title: "context off", detail: "panels only (default)", mono: true, run: () => { close(); consoleLink.type("itt context off"); } },
        { id: "dis-fn", section: "SETTINGS", title: "disasm function", detail: ui.get().disasmMode === "function" ? "current · whole function around pc" : "whole function around pc", mono: true,
          run: () => ui.set({ disasmMode: "function", paletteOpen: false }) },
        { id: "dis-near", section: "SETTINGS", title: "disasm near", detail: ui.get().disasmMode === "near" ? "current · N lines around pc" : "N lines around pc", mono: true,
          run: () => ui.set({ disasmMode: "near", paletteOpen: false }) },
      ];
      const ln = /^disasm\s+lines\s+(\d+)$/i.exec(rest);
      settings.push({ id: "dis-lines", section: "SETTINGS", title: ln ? `disasm lines ${ln[1]}` : "disasm lines <n>", mono: true,
        detail: `lines around pc in the near view (now ${ui.get().disasmLines})`,
        run: () => { if (ln) ui.set({ disasmLines: Math.max(5, Math.min(400, Number(ln[1]))), paletteOpen: false }); } });
      if (ln) return settings.filter((i) => i.id === "dis-lines");
      return settings.map((i) => ({ ...i, score: fuzzyScore(rest, i.title) })).filter((i) => i.score >= 0).sort((a, b) => b.score! - a.score!);
    }
    const [word, ...restWords] = trimmed.split(/\s+/);
    const arg = restWords.join(" ").trim() || undefined;

    if (/^zoom$/i.test(word)) {
      for (const p of PANELS) {
        const sc = fuzzyScore(arg ?? "", p);
        if (sc >= 0) out.push({ id: `zoom-${p}`, section: "ZOOM", title: `zoom ${p}`, hint: "Alt Z", mono: true, score: sc,
          run: () => ui.set({ zoom: p, paletteOpen: false }) });
      }
      return out.sort((a, b) => b.score! - a.score!);
    }

    // cyclic [n] / cyclic find <value>: the offset finder.
    let cycItems: Item[] = [];
    if (/^cyclic$/i.test(word)) {
      const find = /^(?:find|-l)\s+(\S+)$/i.exec(arg ?? "");
      if (find) {
        cycItems = [{ id: "cyc-find", section: "CYCLIC", title: `cyclic find ${find[1]}`, mono: true,
          detail: cycFound === null ? "…" : cycFound < 0 ? "not from the pattern" : `offset ${cycFound} (0x${cycFound.toString(16)})`,
          hint: "↵ copy", run: () => { ui.set({ paletteOpen: false }); if (cycFound !== null && cycFound >= 0) void navigator.clipboard?.writeText(String(cycFound)).catch(() => {}); } }];
      } else {
        const n = Math.max(1, Math.min(65536, Number(/^\d+$/.test(arg ?? "") ? arg : 200)));
        cycItems = [{ id: "cyc-send", section: "CYCLIC", title: `cyclic ${n}`, mono: true,
          detail: "send the pattern to the program and continue; the crash shows the offset", hint: "↵ send+continue · ⇧↵ copy · Ctrl↵ send only",
          run: (mode) => { ui.set({ paletteOpen: false }); if (mode === "shift") void copyCyclic(n); else void sendCyclic(n, mode !== "ctrl"); } }];
      }
      return cycItems;
    }
    // inspect <expr> [as <type>]: a value as a tree (structs, arrays, pointers).
    if (/^(inspect|struct|array|x)$/i.test(word) && arg) {
      const m = /^(.*?)\s+as\s+(.+)$/i.exec(arg);
      const e = (m ? m[1] : arg).trim(), t = m ? m[2].trim() : (/^(struct|array)$/i.test(word) ? "" : "");
      return [{ id: "inspect", section: "INSPECT", title: `inspect ${e}${t ? ` as ${t}` : ""}`, mono: true,
        detail: "fields, elements and pointers as a tree; live", hint: "↵",
        run: () => { ui.set({ paletteOpen: false }); openInspect(e, t || null); } }];
    }
    // vars <function>: that function's variables (live if running, its stack layout otherwise).
    if (/^(vars|variables|locals)$/i.test(word) && arg) {
      return [{ id: "vars-func", section: "VARIABLES", title: `vars ${arg}`, mono: true,
        detail: "live if it's on the stack, otherwise its stack layout", hint: "↵",
        run: () => { ui.set({ paletteOpen: false }); showVars({ func: arg }); } }];
    }
    // watch <expr>: add to the Watch window.
    if (/^watch$/i.test(word) && arg) {
      return [{ id: "watch-add", section: "WATCH", title: `watch ${arg}`, mono: true, detail: "evaluate at every stop", hint: "↵",
        run: () => { ui.set({ paletteOpen: false }); addWatch(arg); } }];
    }
    // Save points.
    if (/^(save|restore|checkpoint)/i.test(trimmed)) {
      out.push({ id: "cp-save", section: "SAVE POINTS", title: "Save point here", hint: "Alt S", run: () => { ui.set({ paletteOpen: false }); void savePoint(); } });
      for (const sp of [...xp.get().saves].reverse()) {
        out.push({ id: `cp-${sp.id}`, section: "SAVE POINTS", title: `Back to ${sp.label}`, mono: true, detail: sp.pc, hint: "Alt R",
          run: () => { ui.set({ paletteOpen: false }); void restoreSave(sp.id); } });
      }
    }

    // b <function>: breakpoint at it (added first after the windows are sorted by score).
    let bpItem: Item | null = null;
    if (/^(b|break)$/i.test(word) && arg) {
      bpItem = ({ id: "bp-add", section: "BREAKPOINT", title: `break ${arg}`, mono: true, detail: "add a breakpoint", hint: "↵",
        run: () => { ui.set({ paletteOpen: false }); bridge.call("bp.add", { location: arg }).then(() => toast(`Breakpoint at ${arg}`), (e) => toast(e.message, "danger")); } });
    }

    for (const w of WINDOWS) {
      const sc = trimmed ? Math.max(fuzzyScore(word, w.title), ...w.words.split(" ").map((x) => fuzzyScore(word, x))) : 0;
      if (sc < 0) continue;
      const a = w.kind === "memory" || w.kind === "telescope" || w.kind === "disasm" ? arg ?? (w.kind === "memory" ? undefined : w.kind === "disasm" ? "$pc" : "$rsp")
        : w.kind === "cfg" ? arg : undefined;
      out.push({
        id: `win-${w.kind}`, section: "OPEN AS WINDOW", title: w.title, score: sc,
        detail: a ? `at ${a}${resolved && resolved !== "err" && arg ? ` → ${resolved.addr}${resolved.sym ? ` · ${resolved.sym}` : ""}` : ""}` : w.detail,
        hint: "↵ open · ⇧↵ dock",
        run: (mode, rect) => {
          if (mode === "ctrl") { ui.set({ paletteOpen: false }); return consoleLink.type(w.cmd(a)); }
          if (mode === "shift" && w.dock) {
            if (w.kind === "memory" && a) showInMemory(a);
            w.dock();
            return ui.set({ paletteOpen: false });
          }
          openWindow(w.kind, a, rect ? { x: rect.left, y: rect.top, w: rect.width, h: rect.height } : undefined);
        },
      });
    }
    out.sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
    if (bpItem) out.unshift(bpItem);
    const cpItems = out.filter((i) => i.id.startsWith("cp-"));
    if (cpItems.length) { for (const i of cpItems) out.splice(out.indexOf(i), 1); out.unshift(...cpItems); }

    // Plugin views.
    for (const v of pluginViews) {
      const sc = trimmed ? Math.max(fuzzyScore(word, v.title), fuzzyScore(word, v.name), ...v.title.split(/\s+/).map((x) => fuzzyScore(word, x))) : -1;
      if (sc < 0) continue;
      out.push({ id: `plug-${v.name}`, section: "PLUGINS", title: v.title, detail: v.description, tag: v.plugin, score: sc, hint: "↵ open",
        run: (_m, rect) => openWindow("plugin", v.name, rect ? { x: rect.left, y: rect.top, w: rect.width, h: rect.height } : undefined, v.title) });
    }

    // Functions of this binary: Enter shows it in the Disassembly panel, Shift+Enter in a window.
    if (fnList && trimmed && !/\s/.test(trimmed)) {
      const penalty = { user: 0, plt: 20, crt: 50 } as const;
      const hits = fnList.map((f) => ({ f, raw: fuzzyScore(trimmed, f.name) })).filter((x) => x.raw >= 0)
        .map((x) => ({ f: x.f, sc: x.raw - penalty[x.f.kind] })).sort((a, b) => b.sc - a.sc).slice(0, 8);
      for (const { f, sc } of hits) {
        out.push({ id: `fn-${f.addr}-${f.name}`, section: "FUNCTIONS", title: f.name, mono: true, score: sc, tag: f.kind === "user" ? undefined : f.kind,
          detail: `${f.addr}${f.size ? ` · ${f.size} B` : ""}`, hint: "↵ disasm · ⇧↵ window",
          run: (mode, rect) => {
            if (mode === "ctrl") { ui.set({ paletteOpen: false }); return consoleLink.type(`disassemble ${f.name}`); }
            if (mode === "shift") return void openWindow("disasm", f.addr, rect ? { x: rect.left, y: rect.top, w: rect.width, h: rect.height } : undefined);
            showCode(f.addr);
            ui.set({ paletteOpen: false });
            setTimeout(() => focusPanel("disasm"), 0);
          } });
      }
    }

    if (gotoExpr) {
      out.push({ id: "goto", section: "GO TO", title: `@ ${gotoExpr}`, mono: true,
        detail: resolved === "err" ? "can't resolve" : resolved ? `${resolved.addr}${resolved.sym ? ` · ${resolved.sym}` : ""} · ${resolved.kind}` : "resolving…",
        hint: "↵ Memory · ⇧↵ window", run: (mode) => { if (mode === "shift") openWindow("memory", gotoExpr); else { showInMemory(gotoExpr); ui.set({ paletteOpen: false }); } } });
    }
    for (const [action, title, keys] of ACTIONS) {
      const sc = trimmed ? fuzzyScore(trimmed, title) : 0;
      if (sc < 0 || (!trimmed && action !== "start" && action !== "continue" && action !== "next")) continue;
      if (action.startsWith("r") && action !== "restart" && action !== "record" && !app.get().record.active && !/rev/i.test(trimmed)) continue;
      if (action === "start" && state === "stopped") continue;
      out.push({ id: `act-${action}`, section: "ACTIONS", title, hint: keys, score: sc, run: () => { ui.set({ paletteOpen: false }); void run(action); } });
    }
    if (trimmed && !gotoExpr) {
      out.push({ id: "cmd", section: "RUN IN CONSOLE", title: `> ${trimmed}`, detail: "pwndbg command", hint: "Ctrl ↵", mono: true,
        run: () => { ui.set({ paletteOpen: false }); consoleLink.type(trimmed); } });
    }
    return out;
  }, [trimmed, gotoExpr, resolved, state, fnList, cycFound, pluginViews]);

  useEffect(() => setSel(0), [trimmed]);
  useEffect(() => {
    list.current?.querySelector(".pal-item.sel")?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  const activate = (i: number, mode: Mode) => {
    const it = items[i];
    if (!it) return;
    const rect = list.current?.querySelectorAll(".pal-item")[i]?.getBoundingClientRect();
    if (mode === "shift" && it.id === "cmd" && items.some((x) => x.id === "cmd-pin")) {
      return items.find((x) => x.id === "cmd-pin")!.run("enter", rect);
    }
    if (mode === "ctrl" && !it.id.startsWith("win-") && !it.id.startsWith("cmd")) {
      ui.set({ paletteOpen: false });
      return consoleLink.type(trimmed.replace(/^[>@:]\s*/, ""));
    }
    it.run(mode, rect);
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
    else if (e.key === "Enter") { e.preventDefault(); activate(sel, e.ctrlKey ? "ctrl" : e.shiftKey ? "shift" : "enter"); }
    else if (e.key === "Escape") { e.preventDefault(); ui.set({ paletteOpen: false }); }
    else if (e.key === "Tab") {
      e.preventDefault();
      const it = items[sel];
      if (it && it.id.startsWith("win-")) setQ(it.title.toLowerCase() + " ");
      else if (it && it.id.startsWith("fn-")) setQ(it.title);
    }
  };

  let lastSection = "";
  return (
    <motion.div className="palette" role="dialog" aria-label="Command palette" data-testid="palette"
      initial={{ opacity: 0, y: -12, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: -8, scale: 0.98, transition: { duration: 0.09, ease: easing.in } }}
      transition={{ duration: 0.14, ease: easing.out }}>
      <div className="pal-input">
        <Icon name="search" />
        <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={onKey} spellCheck={false}
          placeholder="pwnme · vars · b vuln · mem rsp+0x40 · > telescope · @ main · : disasm lines 40" aria-label="Command" />
        <span className="legend">&gt; cmd &nbsp; @ addr &nbsp; : settings</span>
        <span className="key">Esc</span>
      </div>
      <div className="pal-list" ref={list}>
        {items.length === 0 && <div className="empty">No matches. Prefix with &gt; to run it as a pwndbg command.</div>}
        {items.map((it, i) => {
          const head = it.section !== lastSection ? <div className="pal-sec" key={`s-${it.section}`}>{it.section}</div> : null;
          lastSection = it.section;
          return [head, (
            <div key={it.id} className={`pal-item ${i === sel ? "sel" : ""}`} data-item={it.id}
              onMouseMove={() => setSel(i)} onClick={(e) => activate(i, e.ctrlKey ? "ctrl" : e.shiftKey ? "shift" : "enter")}>
              <span className={`t ${it.mono ? "mono" : ""}`}>{it.title}</span>
              {it.detail && <span className="d">{it.detail}</span>}
              {it.tag && <span className="tag">{it.tag}</span>}
              {it.hint && <span className="h">{it.hint}</span>}
            </div>
          )];
        })}
      </div>
      <div className="pal-foot">
        {[["↑↓", "move"], ["↵", "open window"], ["⇧↵", "dock"], ["Ctrl ↵", "run in console"], ["Tab", "complete"]].map(([k, l]) => (
          <span key={k}><span className="key">{k}</span> {l}</span>
        ))}
      </div>
    </motion.div>
  );
}
