// Control-flow graph of a function: basic blocks laid out top-down (dagre), branches as arrows
// (green = taken, red = fall-through, blue = jmp; dashed when it goes back up: a loop). Live: the
// pc's block is highlighted with the marker on its row, the view follows it, and when pc is on a
// conditional jump the edge it will take (pwndbg's emulation) is drawn bold and animated.

import dagre from "@dagrejs/dagre";
import { animate } from "motion/react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import type { DisasmSlice, Insn } from "../lib/types";
import { app } from "../state/app";
import { toast, ui } from "../state/ui";
import { Pointer, useMotionOn } from "../components/common";

export interface CfgBlock { id: string; start: string; end: string; insns: Insn[]; kind: string; indirect: boolean }
export interface CfgEdge { from: string; to: string; kind: "true" | "false" | "jump" | "fall"; back: boolean }
export interface Cfg { func: { name: string | null; start: string }; entry: string; blocks: CfgBlock[]; edges: CfgEdge[]; truncated: boolean; insn_count: number }

const ROW = 18, HEAD = 22, PADX = 12, CH = 7.25; // JetBrains Mono 12px ≈ 7.25px per character
const BAR = 30; // the toolbar over the graph

const cache = new Map<string, Promise<Cfg>>();
let cacheKey = "";
export function loadCfg(addr: string): Promise<Cfg> {
  const pid = `${app.get().hello?.pid ?? 0}`;
  if (pid !== cacheKey) { cache.clear(); cacheKey = pid; }
  if (!cache.has(addr)) {
    const p = bridge.call<Cfg>("cfg.function", { addr }, 30_000);
    p.catch(() => cache.delete(addr));
    cache.set(addr, p);
  }
  return cache.get(addr)!;
}

const rowText = (i: Insn, start: bigint) => {
  const off = BigInt(i.addr) - start;
  return { off: `+${off.toString(16)}`, text: `${i.mnemonic} ${i.target_sym ? `${i.op_str} <${i.target_sym}>` : i.op_str}` };
};

function layout(cfg: Cfg) {
  const start = BigInt(cfg.func.start);
  const g = new dagre.graphlib.Graph({ multigraph: true }); // a jcc can reach one block twice
  g.setGraph({ rankdir: "TB", nodesep: 36, ranksep: 46, edgesep: 14, marginx: 30, marginy: 30 });
  g.setDefaultEdgeLabel(() => ({}));
  const size = new Map<string, { w: number; h: number }>();
  for (const b of cfg.blocks) {
    const longest = Math.max(...b.insns.map((i) => { const r = rowText(i, start); return r.off.length + 1 + r.text.length; }), 12);
    // text + the row's fixed parts (gutter, offset and mnemonic columns, gaps)
    const w = Math.min(680, Math.max(180, Math.round(longest * CH + PADX * 2 + 64)));
    const h = HEAD + b.insns.length * ROW + 8;
    size.set(b.id, { w, h });
    g.setNode(b.id, { width: w, height: h });
  }
  cfg.edges.forEach((e, k) => g.setEdge(e.from, e.to, { k }, `e${k}`));
  dagre.layout(g);
  const pos = new Map<string, { x: number; y: number; w: number; h: number }>();
  for (const b of cfg.blocks) {
    const n = g.node(b.id);
    const s = size.get(b.id)!;
    pos.set(b.id, { x: n.x - s.w / 2, y: n.y - s.h / 2, w: s.w, h: s.h });
  }
  const paths = cfg.edges.map((e, k) => {
    const pts = g.edge({ v: e.from, w: e.to, name: `e${k}` })?.points ?? [];
    return smooth(pts);
  });
  const gr = g.graph();
  return { pos, paths, width: (gr.width ?? 600) + 60, height: (gr.height ?? 400) + 60 };
}

function smooth(pts: { x: number; y: number }[]): string {
  if (pts.length < 2) return "";
  let d = `M ${pts[0].x} ${pts[0].y}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const m = { x: (pts[i].x + pts[i + 1].x) / 2, y: (pts[i].y + pts[i + 1].y) / 2 };
    d += ` Q ${pts[i].x} ${pts[i].y} ${m.x} ${m.y}`;
  }
  const last = pts[pts.length - 1];
  return d + ` L ${last.x} ${last.y}`;
}

/** Graph of the function containing `addr` (or pc when following). */
// Pan/zoom (and "follow pc") per place and function: switching to the listing and back, or a
// window being re-created, comes back to the same view instead of resetting.
const saved = new Map<string, { x: number; y: number; k: number; follow: boolean }>();

export function CfgView({ addr, follow = true, scope = "panel" }: { addr: string | null; follow?: boolean; scope?: string }) {
  const slice = useStore(app, (s) => s.slices.disasm) as DisasmSlice | undefined;
  const stopped = useStore(app, (s) => s.state === "stopped");
  const bps = useStore(app, (s) => s.breakpoints);
  const motionOn = useMotionOn();
  const want = addr ?? slice?.func?.start ?? slice?.pc ?? null;
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const view = useRef({ x: 0, y: 0, k: 1 });
  const canvas = useRef<HTMLDivElement>(null);
  const [, force] = useState(0);
  const [followPc, setFollowPcState] = useState(follow);
  const keyOf = () => (cfg ? `${scope}:${cfg.entry}` : null);
  const remember = (patch: Partial<{ follow: boolean }> = {}) => {
    const k = keyOf();
    if (k) saved.set(k, { ...view.current, follow: followPc, ...patch });
  };
  const setFollowPc = (on: boolean) => { setFollowPcState(on); remember({ follow: on }); };

  useEffect(() => {
    if (!want || !stopped) return;
    let live = true;
    loadCfg(want).then((c) => { if (live) { setCfg(c); setErr(null); } }, (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [want, stopped]);

  const L = useMemo(() => (cfg ? layout(cfg) : null), [cfg]);
  // Live data for the rows near pc: pwndbg's annotations and "will this jump be taken".
  const live = useMemo(() => new Map((slice?.insns ?? []).map((i) => [i.addr, i])), [slice]);
  const pc = slice?.pc ?? null;
  const pcBlock = cfg && pc ? cfg.blocks.find((b) => BigInt(b.start) <= BigInt(pc) && BigInt(pc) < BigInt(b.end)) ?? null : null;
  const pcInsn = pc ? live.get(pc) : undefined;
  const predicted = pcBlock && pcInsn && pcInsn.taken !== undefined && pcBlock.insns[pcBlock.insns.length - 1].addr === pc
    ? (pcInsn.taken ? "true" : "false") : null;
  const bpAt = useMemo(() => { const m = new Map<string, boolean>(); for (const b of bps) for (const a of b.addrs) m.set(a, b.enabled || m.get(a) === true); return m; }, [bps]);

  const apply = () => {
    if (canvas.current) canvas.current.style.transform = `translate(${view.current.x}px, ${view.current.y}px) scale(${view.current.k})`;
    remember();
  };
  const moveTo = (x: number, y: number, k = view.current.k, smoothly = motionOn) => {
    const from = { ...view.current };
    if (!smoothly) { view.current = { x, y, k }; apply(); return; }
    void animate(0, 1, { duration: 0.32, ease: [0.22, 1, 0.36, 1], onUpdate: (t) => {
      view.current = { x: from.x + (x - from.x) * t, y: from.y + (y - from.y) * t, k: from.k + (k - from.k) * t };
      apply();
    } });
  };
  const fit = (smoothly = motionOn) => {
    const el = box.current;
    if (!el || !L) return;
    const top = BAR, avail = el.clientHeight - BAR - 18; // below the toolbar, above the hint
    const k = Math.min(1, Math.max(0.2, Math.min(el.clientWidth / L.width, avail / L.height)));
    moveTo((el.clientWidth - L.width * k) / 2, top + Math.max(0, (avail - L.height * k) / 2), k, smoothly);
  };
  const center = (id: string, smoothly = motionOn) => {
    const el = box.current, p = L?.pos.get(id);
    if (!el || !p) return;
    const k = view.current.k;
    moveTo(el.clientWidth / 2 - (p.x + p.w / 2) * k, BAR + (el.clientHeight - BAR) / 3 - (p.y + Math.min(p.h, 200) / 2) * k, k, smoothly);
  };

  // A new graph: fit it (or show pc's block at 100%); then follow pc while stepping.
  const shown = useRef<string | null>(null);
  useLayoutEffect(() => {
    if (!L || !cfg) return;
    if (shown.current !== cfg.entry) {
      shown.current = cfg.entry;
      const back = saved.get(`${scope}:${cfg.entry}`);
      if (back) { // seen before: exactly where you left it
        view.current = { x: back.x, y: back.y, k: back.k };
        if (back.follow !== followPc) setFollowPcState(back.follow);
        apply();
        return;
      }
      view.current = { x: 0, y: 0, k: 1 };
      if (pcBlock && followPc) center(pcBlock.id, false); else fit(false);
      return;
    }
    if (!followPc || !pcBlock) return;
    const el = box.current!, p = L.pos.get(pcBlock.id)!, v = view.current;
    const rowY = p.y + HEAD + pcBlock.insns.findIndex((i) => i.addr === pc) * ROW;
    const sx = p.x * v.k + v.x, sy = rowY * v.k + v.y;
    if (sx < 0 || sx + p.w * v.k > el.clientWidth || sy < BAR + 20 || sy > el.clientHeight - 60) center(pcBlock.id);
  }, [L, cfg, pc]); // eslint-disable-line react-hooks/exhaustive-deps

  // Pan: drag the background or scroll; zoom: Ctrl+wheel (around the cursor) or +/-; 0 fits.
  const onWheel = (e: WheelEvent) => {
    const v = view.current;
    if (e.ctrlKey || e.metaKey) {
      const r = box.current!.getBoundingClientRect();
      const mx = e.clientX - r.left, my = e.clientY - r.top;
      const k = Math.min(2, Math.max(0.15, v.k * Math.exp(-e.deltaY * 0.0015)));
      view.current = { k, x: mx - (mx - v.x) * (k / v.k), y: my - (my - v.y) * (k / v.k) };
    } else {
      view.current = { ...v, x: v.x - (e.shiftKey ? e.deltaY : e.deltaX), y: v.y - (e.shiftKey ? 0 : e.deltaY) };
    }
    apply();
  };
  const onDown = (e: React.PointerEvent) => {
    if ((e.target as HTMLElement).closest(".cfg-row, .ptr, button")) return;
    const sx = e.clientX, sy = e.clientY, v0 = { ...view.current };
    const move = (ev: PointerEvent) => { view.current = { ...v0, x: v0.x + ev.clientX - sx, y: v0.y + ev.clientY - sy }; apply(); };
    const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };
  const onKey = (e: React.KeyboardEvent) => {
    const v = view.current, el = box.current!;
    const zoom = (f: number) => { const k = Math.min(2, Math.max(0.15, v.k * f)); moveTo(el.clientWidth / 2 - (el.clientWidth / 2 - v.x) * (k / v.k), el.clientHeight / 2 - (el.clientHeight / 2 - v.y) * (k / v.k), k); };
    if (e.key === "+" || e.key === "=") zoom(1.2);
    else if (e.key === "-") zoom(1 / 1.2);
    else if (e.key === "0") fit();
    else if (e.key === "." && pcBlock) center(pcBlock.id);
    else return;
    e.preventDefault();
  };
  useEffect(() => { apply(); force((n) => n + 1); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const focus = useStore(ui, (s) => s.disasmFocus);
  useEffect(() => {
    if (!focus || !cfg || !L) return;
    const b = cfg.blocks.find((x) => x.insns.some((i) => i.addr === focus.addr));
    if (!b) return;
    center(b.id);
    const row = box.current?.querySelector<HTMLElement>(`.cfg-row[data-addr="${focus.addr}"]`);
    if (row) { row.classList.remove("focus-flash"); void row.offsetWidth; row.classList.add("focus-flash"); }
  }, [focus, cfg, L]); // eslint-disable-line react-hooks/exhaustive-deps
  // A native, non-passive wheel listener: React's onWheel is passive, so it can't stop the browser
  // from zooming the whole page on Ctrl+scroll (or a touchpad pinch) or scrolling it on a plain scroll.
  const wheelRef = useRef(onWheel);
  wheelRef.current = onWheel;
  const [boxEl, setBoxEl] = useState<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!boxEl) return;
    const h = (e: WheelEvent) => { e.preventDefault(); wheelRef.current(e); };
    boxEl.addEventListener("wheel", h, { passive: false });
    return () => boxEl.removeEventListener("wheel", h);
  }, [boxEl]);

  if (err) return <div className="err">{err}</div>;
  if (!cfg || !L) return <div className="empty">{stopped ? "Building the graph…" : "The graph needs a stopped program."}</div>;
  const start = BigInt(cfg.func.start);
  return (
    <div className="cfg" ref={(el) => { box.current = el; setBoxEl(el); }} tabIndex={-1} onPointerDown={onDown} onKeyDown={onKey} data-testid="cfg">
      <div className="cfg-bar">
        <span className="mono">{cfg.func.name ?? cfg.func.start} · {cfg.blocks.length} blocks · {cfg.insn_count} ins{cfg.truncated ? " · truncated" : ""}</span>
        {predicted && <span className={`cfg-pred ${predicted}`} data-testid="cfg-prediction">{pcInsn!.mnemonic}: {predicted === "true" ? "will jump" : "falls through"}</span>}
        <span className="spacer" />
        <button className={`chip ${followPc ? "on" : ""}`} onClick={() => setFollowPc(!followPc)} title="Keep pc's block in view">follow pc</button>
        <button className="chip" onClick={() => fit()} title="Fit (0)">fit</button>
        <button className="chip" onClick={() => pcBlock && center(pcBlock.id)} title="Go to pc (.)">pc</button>
      </div>
      <div className="cfg-canvas" ref={canvas} style={{ width: L.width, height: L.height }}>
        <svg width={L.width} height={L.height} className="cfg-edges">
          <defs>
            {["true", "false", "jump", "fall"].map((k) => (
              <marker key={k} id={`cfg-a-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" className={`cfg-ah ${k}`} />
              </marker>
            ))}
          </defs>
          {cfg.edges.map((e, k) => {
            const hot = predicted !== null && pcBlock?.id === e.from;
            const taken = hot && e.kind === predicted;
            return <path key={k} d={L.paths[k]} className={`cfg-edge ${e.kind} ${e.back ? "back" : ""} ${hot ? (taken ? "taken" : "untaken") : ""}`}
              markerEnd={`url(#cfg-a-${e.kind})`} data-edge={`${e.from}>${e.to}:${e.kind}`} />;
          })}
        </svg>
        {cfg.blocks.map((b) => {
          const p = L.pos.get(b.id)!;
          const cur = pcBlock?.id === b.id;
          return (
            <div key={b.id} className={`cfg-block ${cur ? "cur" : ""} ${b.id === cfg.entry ? "entry" : ""}`} data-block={b.id}
              style={{ left: p.x, top: p.y, width: p.w, height: p.h }}>
              <div className="cfg-head"><span>{b.id === cfg.entry ? `${cfg.func.name ?? "entry"}` : `loc_${b.start.slice(2)}`}</span>
                {b.indirect && <span className="c-warn">indirect jump</span>}{b.kind === "end" && <span className="c-muted">ret</span>}</div>
              {b.insns.map((i0) => {
                const i = live.get(i0.addr) ?? i0;
                const r = rowText(i, start);
                const bp = bpAt.get(i.addr);
                return (
                  <div key={i.addr} className={`cfg-row ${i.addr === pc ? "pc" : ""}`} data-addr={i.addr} title={i.addr}
                    onDoubleClick={() => bridge.call("bp.toggle_at", { addr: i.addr }).catch((e) => toast(e.message, "danger"))}>
                    <span className="g">{bp !== undefined ? <span className={`bp ${bp ? "" : "off"}`} /> : i.addr === pc ? "►" : ""}</span>
                    <span className="o">{r.off}</span>
                    <span className={`m ${i.is_call ? "call" : i.is_jump ? "jmp" : i.is_ret ? "ret" : ""}`}>{i.mnemonic}</span>
                    <span className="a">{i.target && i.is_call ? <Pointer addr={i.target} kind="code">{i.target_sym ? `${i.op_str} <${i.target_sym}>` : i.op_str}</Pointer> : i.op_str}</span>
                  </div>
                );
              })}
            </div>
          );
        })}
      </div>
      <div className="cfg-hint">drag / scroll to pan · Ctrl+wheel or +/− zoom · 0 fit · . pc · double-click a row: breakpoint · click a call: open it</div>
    </div>
  );
}
