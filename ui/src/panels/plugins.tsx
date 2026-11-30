// Plugin windows: a view's input fields + its data drawn by kind (table, text, graph, JSON),
// the Plugins window (status, errors, reload, new plugin), and pinned-command windows.

import { motion } from "motion/react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { bridge } from "../lib/conn";
import { plugins, refreshPlugins, savedParams, setParams, type PluginView } from "../lib/plugins";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { openWindow, toast } from "../state/ui";
import { spring } from "../theme/motion";
import { Ansi, Pointer, useMotionOn } from "../components/common";

const ADDR = /^0x[0-9a-f]{4,16}$/i;

function useWant(slice: string, on = true) {
  const up = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    if (!up || !on) return;
    void bridge.call("slices.want", { slice, on: true }).catch(() => {});
    return () => { void bridge.call("slices.want", { slice, on: false }).catch(() => {}); };
  }, [up, slice, on]);
}

// ---------------------------------------------------------------- plugin view window

export function PluginWindow({ view }: { view: string }) {
  const meta = useStore(plugins, (s) => s.views.find((v) => v.name === view));
  const data = useStore(app, (s) => s.slices[view]);
  const err = useStore(app, (s) => (s.meta[view]?.error ? s.meta[view] : null));
  const state = useStore(app, (s) => s.state);
  const stopId = useStore(app, (s) => s.stopId);
  const [ready, setReady] = useState(false);
  const [vals, setVals] = useState<Record<string, string>>({});
  useEffect(() => { if (!meta) void refreshPlugins(); }, [meta]);
  useEffect(() => {
    // Send the saved input values first, then subscribe: the first computation uses them.
    if (!meta) return;
    const v = savedParams(meta);
    setVals(v);
    void setParams(view, v).finally(() => setReady(true));
  }, [meta?.name]); // eslint-disable-line react-hooks/exhaustive-deps
  useWant(view, ready);
  const apply = (next: Record<string, string>) => {
    setVals(next);
    void setParams(view, next).catch((e) => toast(e.message, "danger"));
  };
  if (!meta) return <div className="empty">No view “{view}”: its plugin isn't loaded (Ctrl+K → Plugins).</div>;
  const sug = (data as { suggest?: Suggest } | undefined)?.suggest;
  return (
    <div className="plugwin" data-testid={`plugin-${view}`}>
      {meta.params.length > 0 && <ParamForm meta={meta} vals={vals} setVals={setVals} apply={apply} />}
      <div className="pbody">
        {err && err.stopId >= stopId - 1 ? (
          <div className="ovf danger" data-testid="plugin-error">
            <b>{meta.title} raised:</b> <span className="mono">{err.error}</span>
            {err.traceback && <pre className="tb">{err.traceback}</pre>}
          </div>
        ) : data === undefined ? (
          <div className="empty">{state === "stopped" ? "Computing…" : "Shows up at the next stop."}</div>
        ) : (
          <>
            {sug && sug.values.length > 0 && (
              <div className="suggest" data-testid="plugin-suggest">
                {sug.title && <span className="c-muted">{sug.title}:</span>}
                {sug.values.map((x) => (
                  <button key={x.value} className="chip" title={`${sug.param} = ${x.value}`} onClick={() => apply({ ...vals, [sug.param]: x.value })}>
                    {x.label ?? x.value}</button>
                ))}
              </div>
            )}
            <ViewData data={data} stopId={stopId} />
          </>
        )}
      </div>
    </div>
  );
}

interface Suggest { param: string; title?: string; values: { value: string; label?: string }[] }

function ParamForm({ meta, vals, setVals, apply }: { meta: PluginView; vals: Record<string, string>; setVals: (v: Record<string, string>) => void; apply: (v: Record<string, string>) => void }) {
  return (
    <form className="plugparams" onSubmit={(e) => { e.preventDefault(); apply(vals); }}>
      {meta.params.map((p) => (
        <label key={p.name} title={p.help}>
          <span>{p.label}</span>
          <input value={vals[p.name] ?? ""} placeholder={p.help} data-param={p.name} spellCheck={false}
            onChange={(e) => setVals({ ...vals, [p.name]: e.target.value })} style={{ width: p.name === "head" ? 200 : 90 }} />
        </label>
      ))}
      <button className="tbtn" type="submit">Apply ↵</button>
    </form>
  );
}

function ViewData({ data, stopId }: { data: unknown; stopId: number }) {
  const d = data as { kind?: string } | null;
  if (d && d.kind === "table") return <TableData data={d as TableShape} />;
  if (d && d.kind === "text") return <pre className="plugtext"><Ansi text={(d as { text: string }).text} /></pre>;
  if (d && d.kind === "graph") return <GraphData data={d as GraphShape} stopId={stopId} />;
  return <pre className="plugtext" data-testid="plugin-json">{JSON.stringify(data, null, 2)}</pre>;
}

function Cell({ v }: { v: unknown }) {
  if (typeof v === "string" && ADDR.test(v)) return <Pointer addr={v}>{v}</Pointer>;
  if (typeof v === "string" && v.includes("\x1b[")) return <Ansi text={v} />;
  if (v === null || v === undefined) return <span className="c-muted">—</span>;
  return <>{typeof v === "object" ? JSON.stringify(v) : String(v)}</>;
}

interface TableShape { kind: "table"; columns: string[]; rows: Record<string, unknown>[] }

function TableData({ data }: { data: TableShape }) {
  const [sort, setSort] = useState<{ col: string; dir: 1 | -1 } | null>(null);
  const rows = useMemo(() => {
    if (!sort) return data.rows;
    const num = (x: unknown) => (typeof x === "number" ? x : typeof x === "string" && /^0x[0-9a-f]+$/i.test(x) ? Number(BigInt(x)) : NaN);
    return [...data.rows].sort((a, b) => {
      const x = a[sort.col], y = b[sort.col];
      const nx = num(x), ny = num(y);
      const c = !Number.isNaN(nx) && !Number.isNaN(ny) ? nx - ny : String(x).localeCompare(String(y));
      return c * sort.dir;
    });
  }, [data.rows, sort]);
  return (
    <table className="grid vtable" data-testid="plugin-table">
      <thead><tr>{data.columns.map((c) => (
        <th key={c} style={{ cursor: "pointer" }} onClick={() => setSort((s) => (s?.col === c ? { col: c, dir: (s.dir * -1) as 1 | -1 } : { col: c, dir: 1 }))}>
          {c}{sort?.col === c ? (sort.dir === 1 ? " ▲" : " ▼") : ""}</th>
      ))}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i}>{data.columns.map((c) => <td key={c} className="mono"><Cell v={r[c]} /></td>)}</tr>)}</tbody>
    </table>
  );
}

// ---------------------------------------------------------------- graph (boxes and arrows)

interface GField { name: string; value: string; target?: string | null; link?: boolean; changed?: boolean }
interface GNode { id: string; title: string; subtitle?: string; fields: GField[]; tone?: string }
interface GEdge { from: string; to: string; label?: string; back?: boolean; missing?: boolean }
interface GraphShape { kind: "graph"; nodes: GNode[]; edges: GEdge[]; layout: "auto" | "chain" | "tree"; note?: string }

const NW = 232, HEAD = 34, FROW = 19, GX = 56, GY = 40, PAD = 16;
const nodeH = (n: GNode) => HEAD + n.fields.length * FROW + 8;

function layoutGraph(g: GraphShape, width: number) {
  const fwd = g.edges.filter((e) => !e.back && !e.missing);
  const outs = new Map<string, number>();
  for (const e of fwd) outs.set(e.from, (outs.get(e.from) ?? 0) + 1);
  const chain = g.layout === "chain" || (g.layout === "auto" && [...outs.values()].every((n) => n <= 1));
  const pos = new Map<string, { x: number; y: number; h: number }>();
  if (chain) {
    const per = Math.max(1, Math.floor((width - PAD * 2 + GX) / (NW + GX)));
    let rowY = PAD, rowH = 0;
    g.nodes.forEach((n, i) => {
      const col = i % per;
      if (col === 0 && i > 0) { rowY += rowH + GY; rowH = 0; }
      const h = nodeH(n);
      rowH = Math.max(rowH, h);
      pos.set(n.id, { x: PAD + col * (NW + GX), y: rowY, h });
    });
  } else {
    // Layers by BFS depth from the first node, each layer centred.
    const depth = new Map<string, number>([[g.nodes[0]?.id, 0]]);
    const q = [g.nodes[0]?.id];
    while (q.length) {
      const id = q.shift()!;
      for (const e of fwd) if (e.from === id && !depth.has(e.to)) { depth.set(e.to, depth.get(id)! + 1); q.push(e.to); }
    }
    const layers: GNode[][] = [];
    for (const n of g.nodes) (layers[depth.get(n.id) ?? 0] ??= []).push(n);
    const widest = Math.max(...layers.map((l) => l.length));
    const total = widest * NW + (widest - 1) * (GX / 2);
    let y = PAD;
    for (const l of layers) {
      if (!l) continue;
      const lw = l.length * NW + (l.length - 1) * (GX / 2);
      const x0 = PAD + Math.max(0, (Math.max(total, width - PAD * 2) - lw) / 2);
      let h = 0;
      l.forEach((n, i) => { const nh = nodeH(n); h = Math.max(h, nh); pos.set(n.id, { x: x0 + i * (NW + GX / 2), y, h: nh }); });
      y += h + GY + 10;
    }
  }
  let w = 0, h = 0;
  for (const p of pos.values()) { w = Math.max(w, p.x + NW + PAD); h = Math.max(h, p.y + p.h + PAD); }
  return { pos, chain, w, h };
}

function GraphData({ data, stopId }: { data: GraphShape; stopId: number }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(700);
  const motionOn = useMotionOn();
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth));
    ro.observe(el);
    setWidth(el.clientWidth);
    return () => ro.disconnect();
  }, []);
  const { pos, chain, w, h } = useMemo(() => layoutGraph(data, width), [data, width]);
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const edgePath = (e: GEdge) => {
    const a = pos.get(e.from), b = pos.get(e.to);
    const n = byId.get(e.from);
    if (!a || !b || !n) return null;
    const fi = Math.max(0, n.fields.findIndex((f) => f.name === e.label && f.target === e.to));
    const sy = a.y + HEAD + fi * FROW + FROW / 2;
    if (e.back) { // arc over the top: cycle or prev pointer
      const sx = a.x + NW / 2, tx = b.x + NW / 2, top = Math.min(a.y, b.y) - 14;
      return `M ${a.x + NW - 8} ${sy} C ${a.x + NW + 26} ${sy}, ${sx + 20} ${top}, ${(sx + tx) / 2} ${top} S ${tx - 8} ${b.y - 2}, ${tx} ${b.y}`;
    }
    if (chain) {
      const sx = a.x + NW, tx = b.x, ty = b.y + HEAD / 2;
      if (Math.abs(a.y - b.y) < 1 && tx > sx) return `M ${sx} ${sy} C ${sx + GX / 2} ${sy}, ${tx - GX / 2} ${ty}, ${tx} ${ty}`;
      const mid = a.y + a.h + GY / 2; // wrap to the next row
      return `M ${sx} ${sy} C ${sx + 30} ${sy}, ${sx + 30} ${mid}, ${(sx + tx) / 2} ${mid} S ${tx - 30} ${ty}, ${tx} ${ty}`;
    }
    const sx = a.x + NW - 6, tx = b.x + NW / 2;
    return `M ${sx} ${sy} C ${sx + 30} ${sy}, ${tx} ${b.y - 30}, ${tx} ${b.y}`;
  };
  return (
    <div className="graph" ref={box} data-testid="plugin-graph">
      {data.note && <div className="section graph-note">{data.note}</div>}
      <div className="graph-canvas" style={{ width: w, height: h }}>
        <svg width={w} height={h} className="graph-edges">
          <defs>
            <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" className="arrowhead" />
            </marker>
          </defs>
          {data.edges.map((e, i) => {
            const d = edgePath(e);
            return d ? <path key={i} d={d} className={`edge ${e.back ? "back" : ""}`} markerEnd="url(#arr)" data-edge={`${e.from}>${e.to}`} /> : null;
          })}
        </svg>
        {data.nodes.map((n) => {
          const p = pos.get(n.id)!;
          return (
            <motion.div key={n.id} className={`gnode ${n.tone ? `tone-${n.tone}` : ""}`} data-node={n.id}
              initial={false} animate={{ x: p.x, y: p.y }} transition={motionOn ? spring.window : { duration: 0 }} style={{ width: NW }}>
              <div className="ghead"><Pointer addr={n.id}>{n.title}</Pointer>{n.subtitle && <span className="sub">{n.subtitle}</span>}</div>
              {n.fields.map((f) => (
                <div key={`${f.name}-${f.changed ? stopId : 0}`} className={`gfield ${f.link ? "link" : ""} ${f.changed ? "flash" : ""}`}>
                  <span className="fname">{f.name}</span>
                  <span className="fval">{f.target ? <Pointer addr={f.target}>{f.value}</Pointer> : f.value}</span>
                </div>
              ))}
            </motion.div>
          );
        })}
      </div>
      {data.nodes.length === 0 && !data.note && <div className="empty">Nothing to draw.</div>}
    </div>
  );
}

// ---------------------------------------------------------------- Plugins window

export function PluginsView() {
  const s = useStore(plugins, (x) => x);
  const [busy, setBusy] = useState(false);
  const [newName, setNewName] = useState("");
  useEffect(() => { void refreshPlugins(); }, []);
  const reload = async () => {
    setBusy(true);
    try { plugins.set(await bridge.call("plugins.reload")); toast("Plugins reloaded"); } catch (e) { toast((e as Error).message, "danger"); }
    setBusy(false);
  };
  const create = async () => {
    const name = newName.trim();
    if (!name) return;
    try {
      const r = await bridge.call<{ path: string }>("plugins.new", { name });
      toast(`Created ${r.path}: edit it, saving reloads it`);
      setNewName("");
      await refreshPlugins();
    } catch (e) { toast((e as Error).message, "danger"); }
  };
  return (
    <div className="pbody" data-testid="plugins">
      <div className="section">
        Your plugins: <span className="mono">{s.user_dir}</span> · saving a file reloads it
        <button className="tbtn" style={{ marginLeft: 8 }} onClick={reload} disabled={busy}>Reload all</button>
      </div>
      {s.plugins.map((p) => (
        <div key={p.module} className={`plugrow ${p.ok ? "" : "bad"}`} data-plugin={p.name}>
          <div className="row">
            <span className={p.ok ? "c-ok" : "c-danger"}>{p.ok ? "●" : "✗"}</span>
            <b>{p.name}</b>
            <span className="grow c-muted">{p.doc}</span>
            {p.views.map((v) => {
              const meta = s.views.find((x) => x.name === v);
              return <button key={v} className="tbtn" onClick={() => openWindow("plugin", v, undefined, meta?.title ?? v)}>open {meta?.title ?? v}</button>;
            })}
          </div>
          <div className="c-muted mono plugpath">{p.path}{p.rpcs.length ? ` · rpc: ${p.rpcs.join(", ")}` : ""}</div>
          {!p.ok && <pre className="tb" data-testid="plugin-load-error">{p.traceback ?? p.error}</pre>}
        </div>
      ))}
      {s.plugins.length === 0 && <div className="empty">No plugins found.</div>}
      <form className="hexhead" onSubmit={(e) => { e.preventDefault(); void create(); }}>
        <input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="new plugin name, e.g. my_struct" aria-label="New plugin name" />
        <button className="tbtn" type="submit">Create from template</button>
      </form>
    </div>
  );
}

// ---------------------------------------------------------------- pinned command

export function CommandWindow({ command }: { command: string }) {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const [out, setOut] = useState<{ output: string | null; error: string | null; ms?: number } | null>(null);
  useEffect(() => {
    if (stopId < 0) return;
    let live = true;
    void bridge.call<{ output: string | null; error: string | null; ms?: number }>("cmd.capture", { command }).then(
      (r) => live && setOut(r), (e) => live && setOut({ output: null, error: e.message }),
    );
    return () => { live = false; };
  }, [command, stopId]);
  return (
    <div className="pbody" data-testid="command-window">
      <div className="section mono">pwndbg&gt; {command}{out?.ms !== undefined ? <span className="c-muted"> · {out.ms} ms · re-runs at every stop</span> : null}</div>
      {out?.error ? <div className="err">{out.error}</div>
        : out?.output !== null && out?.output !== undefined ? <pre className="plugtext"><Ansi text={out.output} /></pre>
        : <div className="empty">{stopId < 0 ? "Runs when the program is stopped." : "…"}</div>}
    </div>
  );
}
