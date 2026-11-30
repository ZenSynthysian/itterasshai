import { AnimatePresence, motion } from "motion/react";
import { lazy, memo, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { run } from "../lib/actions";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { functionListing } from "../lib/funcs";
import type { DisasmSlice, FuncListing, Insn, TeleRow } from "../lib/types";
import { app, sliceAt } from "../state/app";
import { codeBack, openWindow, toast, ui } from "../state/ui";
import { duration, easing, spring } from "../theme/motion";
import { Ansi, Panel, Pointer, kindClass, useMotionOn } from "../components/common";
import { Icon } from "../components/Icons";
import { CrashCard } from "./exploit";
import { showVars } from "./vars";
import { ropLabels } from "./RopView";

// dagre + the graph view: loaded the first time a graph is shown.
const CfgView = lazy(() => import("./CfgView").then((m) => ({ default: m.CfgView })));

const ROW = 22;

function SliceError({ name }: { name: string }) {
  const err = useStore(app, (s) => (s.meta[name]?.stopId === s.stopId ? s.meta[name]?.error : undefined));
  return err ? <div className="err">{name}: {err}</div> : null;
}

// ---------------------------------------------------------------- registers

export function RegistersPanel() {
  const regs = useStore(app, (s) => sliceAt(s, "regs"));
  const stopId = useStore(app, (s) => s.stopId);
  const arch = useStore(app, (s) => s.hello?.arch.name);
  const n = regs?.changed.length ?? 0;
  return (
    <Panel id="regs" title="Registers" grow meta={`${arch?.replace("i386:", "") ?? "—"}${n ? ` · ${n} changed` : ""}`}>
      <div className="pbody">
        <SliceError name="regs" />
        {!regs && <div className="empty">No registers yet: start the program.</div>}
        {regs?.regs.map((r) => (
          <div key={`${r.name}-${r.changed ? stopId : 0}`} className={`row ${r.changed ? "changed flash" : ""}`} data-reg={r.name}>
            <span className="name">{r.name.toUpperCase()}</span>
            {r.value && (r.chain && r.chain.includes("\x1b") ? (
              <Pointer addr={r.value}><Ansi text={r.chain} /></Pointer>
            ) : <span>{r.value}</span>)}
          </div>
        ))}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------- disassembly

const SPLIT = (lines: number) => { const before = Math.floor((lines - 1) / 3); return { before, after: Math.max(1, lines - 1 - before) }; };

/** Tell the bridge how many near-pc lines to send (the panel's "lines" setting). */
export function useDisasmWindow() {
  const lines = useStore(ui, (s) => s.disasmLines);
  const up = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    if (up) void bridge.call("disasm.configure", SPLIT(lines)).catch(() => {});
  }, [lines, up]);
}

function useBpMap() {
  const bps = useStore(app, (s) => s.breakpoints);
  return useMemo(() => {
    const m = new Map<string, boolean>();
    for (const b of bps) for (const a of b.addrs) m.set(a, b.enabled || m.get(a) === true);
    return m;
  }, [bps]);
}

const InsnRow = memo(function InsnRow({ i, cur, bp, short }: { i: Insn; cur: boolean; bp: boolean | undefined; short: boolean }) {
  return (
    <div className={`row ${cur ? "cur" : ""} ${short ? "short" : ""}`} data-addr={i.addr} style={cur ? { background: "transparent" } : undefined}>
      <span className="gut" title="Toggle breakpoint"
        onClick={() => bridge.call("bp.toggle_at", { addr: i.addr }).catch((e) => toast(e.message, "danger"))}>
        {bp !== undefined && <span className={`bp ${bp ? "" : "off"}`} />}
      </span>
      <span className="addr">{i.addr}</span>
      <span className="sym" title={i.sym ?? undefined}>{i.sym ? (short && i.sym.includes("+") ? `+${i.sym.split("+").pop()}` : `<${i.sym}>`) : ""}</span>
      <span className={`mn ${i.is_call ? "call" : i.is_ret ? "ret" : i.is_jump ? "jmp" : ""}`}>{i.mnemonic}</span>
      <span className="ops">{i.target ? <Pointer addr={i.target} kind="code">{i.target_sym ? `${i.op_str} <${i.target_sym}>` : i.op_str}</Pointer> : i.op_str}</span>
      <span className="grow ann">
        {cur && i.is_call && (
          <span className={`callhint ${i.call_kind === "user" ? "into" : ""}`} data-testid="call-hint">
            {i.call_kind === "user" ? "F7 step into" : i.call_kind === "indirect" ? "F7 into · F8 over" : "library · F7/F8 step over · ⇧F10 into"}
          </span>
        )}
        <Ansi text={i.ann} />
      </span>
    </div>
  );
});

/** Rows + the sliding pc marker. Scrolls the current row into view when it changes. */
function DisasmRows({ insns, cur, scroller, listKey, fade, short = false }: { insns: Insn[]; cur: number | null; scroller: React.RefObject<HTMLDivElement | null>; listKey: string; fade: boolean; short?: boolean }) {
  const bpAt = useBpMap();
  const motionOn = useMotionOn();
  const focus = useStore(ui, (s) => s.disasmFocus);
  useEffect(() => {
    // A requested instruction (e.g. a variable's use): scroll it to the middle and flash it.
    const el = scroller.current;
    if (!focus || !el) return;
    const k = insns.findIndex((i) => i.addr === focus.addr);
    if (k < 0) return;
    el.scrollTo({ top: Math.max(0, 6 + k * ROW - el.clientHeight / 2), behavior: "auto" });
    const row = el.querySelector<HTMLElement>(`.row[data-addr="${focus.addr}"]`);
    if (row) { row.classList.remove("focus-flash"); void row.offsetWidth; row.classList.add("focus-flash"); }
  }, [focus, insns, scroller]);
  const lastKey = useRef<string | null>(null);
  useEffect(() => {
    const el = scroller.current;
    if (!el || cur === null) return;
    const y = 6 + cur * ROW;
    const top = el.scrollTop, h = el.clientHeight;
    const newList = lastKey.current !== listKey;
    lastKey.current = listKey;
    // Like an editor's scroll-off: keep pc MARGIN rows away from the edges, moving only as much
    // as needed. A new listing (another function) or a far jump positions instantly instead:
    // gliding across a whole function makes stepping dizzying.
    const margin = ROW * 3;
    let target: number;
    if (y < top + margin) target = y - margin;
    else if (y + ROW > top + h - margin) target = y + ROW - h + margin;
    else if (newList) target = top; // pc already comfortably visible in the new listing
    else return;
    if (newList || Math.abs(target - top) > h) {
      el.scrollTo({ top: Math.max(0, y - h / 3), behavior: "auto" });
      return;
    }
    el.scrollTo({ top: Math.max(0, target), behavior: motionOn ? "smooth" : "auto" });
  }, [cur, listKey, scroller, motionOn]);
  return (
    <div className="disasm">
      {cur !== null && (
        <motion.div key={listKey} className="marker" data-testid="pc-marker"
          initial={{ y: 6 + cur * ROW, opacity: fade ? 0 : 1 }}
          animate={{ y: 6 + cur * ROW, opacity: 1 }}
          transition={{ y: spring.snappy, opacity: { duration: duration.fast } }} />
      )}
      {insns.map((i, k) => <InsnRow key={i.addr} i={i} cur={k === cur} bp={bpAt.get(i.addr)} short={short} />)}
    </div>
  );
}

/** Merge a whole-function listing with the near-pc slice (which carries pwndbg's annotations). */
function merge(listing: FuncListing | null, near: DisasmSlice | undefined): Insn[] | null {
  if (!listing) return null;
  if (!near) return listing.insns;
  const byAddr = new Map(near.insns.map((i) => [i.addr, i]));
  return listing.insns.map((i) => byAddr.get(i.addr) ?? i);
}

function ModeToggle() {
  const mode = useStore(ui, (s) => s.disasmMode);
  const lines = useStore(ui, (s) => s.disasmLines);
  const set = (n: number) => ui.set({ disasmLines: Math.max(5, Math.min(400, n)) });
  return (
    <span className="seg" onDoubleClick={(e) => e.stopPropagation()}>
      <button className={mode === "function" ? "on" : ""} onClick={() => ui.set({ disasmMode: "function" })} title="Whole function (:disasm function)" data-testid="disasm-mode-function">fn</button>
      <button className={mode === "near" ? "on" : ""} onClick={() => ui.set({ disasmMode: "near" })} title="Lines around pc (:disasm near)" data-testid="disasm-mode-near">near</button>
      <button className={mode === "graph" ? "on" : ""} onClick={() => ui.set({ disasmMode: "graph" })} title="Control-flow graph (Space toggles)" data-testid="disasm-mode-graph">graph</button>
      <button onClick={() => set(lines - 6)} title="Fewer lines around pc" aria-label="Fewer lines">−</button>
      <span className="n" title="Lines around pc (near view, and code without symbols)" data-testid="disasm-lines">{lines}</span>
      <button onClick={() => set(lines + 6)} title="More lines around pc" aria-label="More lines">+</button>
    </span>
  );
}

export function DisasmPanel() {
  const slice = useStore(app, (s) => sliceAt(s, "disasm"));
  const state = useStore(app, (s) => s.state);
  const stopId = useStore(app, (s) => s.stopId);
  const zoomed = useStore(ui, (s) => s.zoom === "disasm");
  const mode = useStore(ui, (s) => s.disasmMode);
  const lines = useStore(ui, (s) => s.disasmLines);
  const pinned = useStore(ui, (s) => s.disasmNav[s.disasmNav.length - 1] ?? null);
  const navDepth = useStore(ui, (s) => s.disasmNav.length);
  const scroller = useRef<HTMLDivElement>(null);
  const [listing, setListing] = useState<FuncListing | null>(null);
  const [more, setMore] = useState<DisasmSlice | null>(null);
  useDisasmWindow();

  const stopped = state === "stopped";
  const wantFn = pinned ?? (mode === "function" && slice?.func ? slice.func.start : null);
  useEffect(() => {
    if (!wantFn) return setListing(null);
    if (!stopped) return; // a step is running: keep the listing on screen (and the scroll position)
    let live = true;
    functionListing(wantFn, Math.max(lines * 2, 64)).then(
      (l) => live && setListing(l),
      (e) => { if (live) { setListing(null); if (pinned) { toast(`Can't disassemble ${pinned}: ${e.message}`, "danger"); codeBack(); } } },
    );
    return () => { live = false; };
  }, [wantFn, stopped, lines, pinned]);

  useEffect(() => {
    // Zoomed near view: ask for more context instead of just stretching.
    if (!zoomed || !stopped || wantFn) return setMore(null);
    let live = true;
    bridge.call<DisasmSlice>("disasm.get", { before: 20, after: 60 }).then((d) => live && setMore(d), () => {});
    return () => { live = false; };
  }, [zoomed, stopId, stopped, wantFn]);

  // Keep the last stop's rows while the program runs (a step lasts milliseconds; swapping in the
  // "Running…" card reset the scroll every step). The rows dim if it keeps running.
  const live = (stopped || state === "running") && slice;
  let insns: Insn[] | null = null, cur: number | null = null, listKey = "", fade = slice?.anchored === false;
  const merged = merge(listing, slice);
  if (merged && listing && (pinned || listing.func?.start === slice?.func?.start)) {
    insns = merged;
    const k = slice ? merged.findIndex((i) => i.addr === slice.pc) : -1;
    cur = k >= 0 ? k : null;
    listKey = `fn:${listing.addr}`;
    fade = false;
    if (!pinned && cur === null) insns = null; // pc isn't on an instruction boundary of this listing
  }
  if (!insns && slice) {
    const d = more ?? slice;
    insns = d.insns;
    cur = d.current;
    listKey = d.insns[0]?.addr + (more ? "z" : "");
  }
  const fnName = (pinned ? listing?.func?.name : slice?.func?.name) ?? null;
  const viewMode = listing && insns === merged ? "function" : "near";
  const meta = mode === "graph"
    ? <span>{fnName ?? "?"} · graph · <span className="c-muted">Space ⇄ listing</span>{pinned ? <span className="pinned"> · viewing · Esc back</span> : null}</span>
    : pinned
    ? <span className="pinned" data-testid="disasm-pinned">viewing {fnName ?? pinned} · Esc back{navDepth > 1 ? ` (${navDepth})` : " to pc"}</span>
    : insns ? `${fnName ?? (cur !== null ? insns[cur]?.sym?.split("+")[0] : "") ?? "?"} · ${insns.length} ins${viewMode === "near" ? ` · near${slice?.func ? "" : " (no symbol)"}` : ""}` : undefined;

  return (
    <Panel id="disasm" title="Disassembly" grow meta={meta} actions={<ModeToggle />}>
      <div className={`pbody ${state === "running" ? "disasm-running" : ""}`} style={{ padding: 0 }} ref={scroller} tabIndex={-1} data-testid="disasm-body" data-view={viewMode}>
        <SliceError name="disasm" />
        {!live && <NoProcess />}
        {live && !pinned && <CrashCard />}
        {live && mode === "graph" && (
          <Suspense fallback={<div className="empty">Loading the graph…</div>}>
            <CfgView addr={pinned} />
          </Suspense>
        )}
        {live && mode !== "graph" && insns && <DisasmRows insns={insns} cur={cur} scroller={scroller} listKey={listKey} fade={fade} short={viewMode === "function"} />}
      </div>
      {live && slice.source && !pinned && (
        <div className="srcbar"><span className="loc">{slice.source.file.split("/").pop()}:{slice.source.line}</span><span>{slice.source.text}</span></div>
      )}
    </Panel>
  );
}

/** A floating Disassembly window on one function (Ctrl+K → function name, Shift+Enter). */
export function DisasmWindow({ expr }: { expr: string }) {
  const stopped = useStore(app, (s) => s.state === "stopped");
  const pc = useStore(app, (s) => s.slices.disasm?.pc);
  const scroller = useRef<HTMLDivElement>(null);
  const [l, setL] = useState<FuncListing | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (!stopped) return;
    let live = true;
    functionListing(expr, 128).then((x) => live && (setL(x), setErr(null)), (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [expr, stopped]);
  if (!stopped && !l) return <div className="empty">Disassembly needs a stopped program.</div>;
  if (err) return <div className="err">{err}</div>;
  if (!l) return <div className="empty">…</div>;
  const k = l.insns.findIndex((i) => i.addr === pc);
  return (
    <div className="pbody" style={{ padding: 0, height: "100%" }} ref={scroller} data-testid="disasm-window">
      <div className="section">{l.func ? `${l.func.name} · ${l.func.start}–${l.func.end} · ${l.insns.length} ins` : `${l.addr} · no symbol bounds`}{l.truncated ? " · truncated" : ""}</div>
      <DisasmRows insns={l.insns} cur={k >= 0 ? k : null} scroller={scroller} listKey={`w:${l.addr}`} fade={false} short={!!l.func} />
    </div>
  );
}

function NoProcess() {
  const state = useStore(app, (s) => s.state);
  const code = useStore(app, (s) => s.exitCode);
  const io = useStore(app, (s) => s.io.available);
  return (
    <div className="cta" data-testid="no-process">
      <div className="ring" />
      <h3>{state === "running" ? "Running…" : state === "exited" ? `Exited with code ${code ?? "?"}` : "Ready when you are"}</h3>
      <p>
        {state === "running"
          ? "Panels show the last stop. Pause with F6."
          : io ? "Start through pio so the Program I/O pane and recvuntil share one pty." : "pwnio is not loaded: the program will use GDB's terminal."}
      </p>
      {state !== "running" && (
        <div className="btns">
          <button className="tbtn primary" onClick={() => run("start")}><Icon name="run" />Start at main <kbd>F5</kbd></button>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- stack / telescope

export function TeleRows({ rows, stopId, base, notes }: { rows: TeleRow[]; stopId: number; base?: string; notes?: Map<string, string> }) {
  const b = base ? BigInt(base) : rows.length ? BigInt(rows[0].addr) : 0n;
  return (
    <div className="tele">
      {rows.map((r) => (
        <div key={`${r.addr}-${r.changed ? stopId : 0}`} className={`row ${r.changed ? "flash" : ""} ${r.labels.includes("rsp") || r.labels.includes("sp") ? "cur" : ""}`} data-addr={r.addr}>
          <span className="off">{r.index.toString(16).padStart(2, "0")}:{(BigInt(r.addr) - b).toString(16).padStart(4, "0")}</span>
          <span className="lab">{r.labels[0] ?? ""}</span>
          <span className="addr">{r.addr}</span>
          <span className="grow">
            {r.value === null ? <span className="c-muted">unreadable</span> :
              r.kind !== "none" ? <Pointer addr={r.value} kind={r.kind}><Ansi text={r.text || r.value} /></Pointer> :
              <Ansi text={r.text || r.value} className={kindClass(r.kind)} />}
          </span>
          {notes?.get(r.addr) && <span className="tele-note" data-testid="rop-note">{notes.get(r.addr)}</span>}
        </div>
      ))}
    </div>
  );
}

export function StackPanel() {
  const st = useStore(app, (s) => sliceAt(s, "stack"));
  const stopId = useStore(app, (s) => s.stopId);
  const zoomed = useStore(ui, (s) => s.zoom === "stack");
  const rop = useStore(app, (s) => sliceAt(s, "rop"));
  const [more, setMore] = useState<TeleRow[] | null>(null);
  useEffect(() => {
    if (!zoomed || !st) return setMore(null);
    let live = true;
    bridge.call<{ rows: TeleRow[] }>("telescope", { addr: st.sp, count: 96 }).then((r) => live && setMore(r.rows), () => {});
    return () => { live = false; };
  }, [zoomed, stopId, st]);
  return (
    <Panel id="stack" title="Stack" grow meta="telescope · rsp" actions={rop ? (
      <button className="chip rop-chip" data-testid="rop-chip" onClick={() => openWindow("rop")} title="The stack read as a ROP chain">
        ⛓ chain · {rop.links.length}</button>) : undefined}>
      <div className="pbody">
        <SliceError name="stack" />
        {!st && <div className="empty">The stack appears at the first stop.</div>}
        {st && <TeleRows rows={more ?? st.rows} stopId={stopId} base={st.sp} notes={ropLabels(rop)} />}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------- backtrace

export function BacktraceList() {
  const bt = useStore(app, (s) => sliceAt(s, "backtrace"));
  if (!bt) return <div className="empty">No frames.</div>;
  const n = bt.frames.length;
  return (
    <AnimatePresence initial={false}>
      {bt.frames.map((f) => (
        <motion.div key={`${n - f.level}-${f.pc}`} layout="position" className={`row btrow ${f.level === 0 ? "cur" : ""}`}
          title="Click: this frame's variables" onClick={(e) => { if (!(e.target as HTMLElement).closest(".ptr")) showVars({ level: f.level }); }}
          initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, pointerEvents: "none" }}
          transition={{ duration: 0.16, ease: easing.out }}>
          <span className={f.level === 0 ? "c-accent b" : "c-muted"} style={{ width: 22 }}>#{f.level}</span>
          <Pointer addr={f.pc} kind="code">{f.pc}</Pointer>
          <span className="grow">{f.sym ?? "??"}</span>
        </motion.div>
      ))}
    </AnimatePresence>
  );
}

export function BacktracePanel() {
  const n = useStore(app, (s) => sliceAt(s, "backtrace")?.frames.length ?? 0);
  const h = useStore(ui, (s) => s.sizes.bottomLeft);
  return (
    <Panel id="backtrace" title="Backtrace" meta={`${n} frames`} style={{ height: h, flex: "none" }}>
      <div className="pbody"><BacktraceList /></div>
    </Panel>
  );
}
