import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { useUserPtrMode } from "./HeapMap";
import { useStore } from "../lib/store";
import type { HeapSlice, TeleRow } from "../lib/types";
import { app } from "../state/app";
import { openWindow, toast, ui } from "../state/ui";
import { Pointer, kindClass } from "../components/common";
import { TeleRows } from "./core";

function b64ToBytes(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const hex2 = (b: number) => b.toString(16).padStart(2, "0");
const asc = (b: number) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".");

function useStopId() {
  return useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
}

// ---------------------------------------------------------------- memory (qword rows)

export function HexView({ expr, rows = 16, editableAddr = true, onExpr }: { expr: string; rows?: number; editableAddr?: boolean; onExpr?: (e: string) => void }) {
  const stopId = useStopId();
  const rbp = useStore(app, (s) => s.slices.regs?.regs.find((r) => r.name === "rbp" || r.name === "ebp")?.value);
  const [data, setData] = useState<{ addr: string; bytes: Uint8Array; kind: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<number | null>(null);
  const [draft, setDraft] = useState(expr);
  useEffect(() => setDraft(expr), [expr]);

  useEffect(() => {
    if (stopId < 0) return;
    let live = true;
    bridge.call("mem.read", { addr: expr, size: rows * 8 }).then(
      (r) => { if (live) { setData({ addr: r.addr, bytes: b64ToBytes(r.b64), kind: r.region.kind }); setError(null); } },
      (e) => live && setError(e.message),
    );
    return () => { live = false; };
  }, [expr, rows, stopId]);

  const base = data ? BigInt(data.addr) : 0n;
  const notes: Record<string, string> = {};
  if (rbp) {
    notes["0x" + BigInt(rbp).toString(16)] = "saved rbp";
    notes["0x" + (BigInt(rbp) + 8n).toString(16)] = "saved rip";
  }
  const write = async (i: number, text: string) => {
    const clean = text.replace(/[^0-9a-f]/gi, "");
    if (clean.length !== 16) return toast("Enter exactly 8 bytes of hex", "warn");
    try {
      await bridge.call("mem.write", { addr: "0x" + (base + BigInt(i * 8)).toString(16), hex: clean });
      setEditing(null);
    } catch (e) {
      toast((e as Error).message, "danger");
    }
  };
  return (
    <div className="hex" data-testid="hexview" data-addr={data?.addr}>
      {editableAddr && (
        <form className="hexhead" onSubmit={(e) => { e.preventDefault(); onExpr?.(draft.trim() || "$rsp"); }}>
          <input aria-label="Memory address" value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} />
          <span className="c-muted mono" style={{ fontSize: 11 }}>{data?.addr} · {rows * 8} B</span>
        </form>
      )}
      {error && <div className="err">{error}</div>}
      {data && Array.from({ length: Math.floor(data.bytes.length / 8) }, (_, i) => {
        const bytes = data.bytes.slice(i * 8, i * 8 + 8);
        const a = "0x" + (base + BigInt(i * 8)).toString(16);
        const note = notes[a];
        return (
          <div key={a} className="row" style={note === "saved rip" ? { background: "var(--state-current-line)" } : undefined}
            onDoubleClick={() => setEditing(i)} title="Double-click to edit">
            <span className="a">{a}</span>
            {editing === i ? (
              <input autoFocus defaultValue={Array.from(bytes, hex2).join(" ")} aria-label={`Edit ${a}`}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void write(i, (e.target as HTMLInputElement).value);
                  if (e.key === "Escape") { e.stopPropagation(); setEditing(null); }
                }} onBlur={() => setEditing(null)} />
            ) : <span className={note === "saved rip" ? "c-code b" : note === "saved rbp" ? "c-stack" : ""}>{Array.from(bytes, hex2).join(" ")}</span>}
            <span className="asc">{Array.from(bytes, asc).join("")}</span>
            {note && <span className={`note ${note === "saved rip" ? "c-code" : "c-stack"}`}>{note}</span>}
          </div>
        );
      })}
    </div>
  );
}

export function MemoryTab() {
  const expr = useStore(ui, (s) => s.memoryExpr);
  const zoomed = useStore(ui, (s) => s.zoom === "memory");
  return <HexView expr={expr ?? "$rsp"} rows={zoomed ? 64 : 12} onExpr={(e) => ui.set({ memoryExpr: e === "$rsp" ? null : e })} />;
}

// ---------------------------------------------------------------- vmmap

export function VmmapView() {
  const pages = useStore(app, (s) => s.slices.vmmap?.pages);
  if (!pages) return <div className="empty">No memory map yet.</div>;
  return (
    <table className="grid" data-testid="vmmap">
      <thead><tr><th>start</th><th>end</th><th>perm</th><th>size</th><th>file</th></tr></thead>
      <tbody>
        {pages.map((p) => (
          <tr key={p.start} className={kindClass(p.kind)}>
            <td><Pointer addr={p.start} kind={p.kind}>{p.start}</Pointer></td><td>{p.end}</td><td>{p.perm}</td>
            <td>{"0x" + (BigInt(p.end) - BigInt(p.start)).toString(16)}</td><td>{p.objfile}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ---------------------------------------------------------------- heap (lazy slice)

export function HeapView() {
  const heap = useStore(app, (s) => s.slices.heap as HeapSlice | undefined);
  const ptr = useStore(app, (s) => s.hello?.arch.ptrsize ?? 8);
  const [mem, setMem] = useUserPtrMode();
  const state = useStore(app, (s) => s.state);
  const bridgeUp = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    if (!bridgeUp) return;
    void bridge.call("slices.want", { slice: "heap", on: true }).catch(() => {});
    return () => { void bridge.call("slices.want", { slice: "heap", on: false }).catch(() => {}); };
  }, [bridgeUp]);
  if (state !== "stopped" && !heap) return <div className="empty">The heap shows up when the program is stopped.</div>;
  if (!heap) return <div className="empty">Reading the heap…</div>;
  if (heap.state === "uninitialized") return <div className="empty" data-testid="heap-empty">No heap yet: malloc hasn't been called.</div>;
  const bins = Object.entries(heap.bins ?? {}).filter(([, rows]) => rows.length);
  // chunk address (header) vs user pointer (what malloc returned = chunk + 2 words)
  const show = (a: string) => (mem ? "0x" + (BigInt(a) + BigInt(2 * ptr)).toString(16) : a);
  return (
    <div data-testid="heap">
      <div className="section heap-mode">
        <span className="seg">
          <button className={mem ? "" : "on"} onClick={() => setMem(false)} data-testid="heap-chunk" title="Chunk addresses (the header): like pwndbg's heap/bins">chunk</button>
          <button className={mem ? "on" : ""} onClick={() => setMem(true)} data-testid="heap-mem" title="User pointers: what malloc returned and your program stores (chunk + 0x10)">user ptr</button>
        </span>
        <span className="c-muted">{mem ? `malloc's pointers (chunk + ${2 * ptr})` : "chunk headers"}</span>
        <span className="grow" />
        <button className="tbtn" onClick={() => openWindow("heapmap")} data-testid="heap-open-map" title="Chunks to scale, free-list arrows, problems, history">map ⤢</button>
      </div>
      {bins.length === 0 && <div className="section">bins <span className="c-muted">all empty</span></div>}
      {bins.map(([name, rows]) => (
        <div key={name}>
          <div className="section">{name}bins</div>
          {rows.map((r) => (
            <div key={r.size} className="row" style={{ height: 20, fontSize: 11 }}>
              <span className="c-muted" style={{ width: 90 }}>{r.size} [{String(r.count).padStart(3)}]</span>
              <span className="grow">
                {r.chunks.map((c, i) => <span key={c}>{i > 0 && <span className="c-muted"> —▸ </span>}<Pointer addr={show(c)} kind="heap">{show(c)}</Pointer></span>)}
                {r.corrupted && <span className="c-danger"> corrupted</span>}
              </span>
            </div>
          ))}
        </div>
      ))}
      <div className="section">chunks <span className="c-muted">{heap.total}{heap.total! > (heap.chunks?.length ?? 0) ? ` (first ${heap.chunks?.length})` : ""}</span></div>
      {heap.warning && <div className="err">{heap.warning}</div>}
      <table className="grid">
        <tbody>
          {heap.chunks?.map((c) => (
            <tr key={c.addr} className={c.changed ? "changed" : ""}>
              <td><Pointer addr={show(c.addr)} kind="heap">{show(c.addr)}</Pointer></td>
              <td>size {c.size}</td>
              <td className={c.status === "used" ? "" : c.status === "top" ? "c-muted" : "c-heap"}>{c.status === "used" ? "in use" : c.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------- breakpoints

export function BreakpointsView() {
  const bps = useStore(app, (s) => s.breakpoints);
  const [loc, setLoc] = useState("");
  const add = async () => {
    if (!loc.trim()) return;
    try {
      await bridge.call("bp.add", { location: loc.trim() });
      setLoc("");
    } catch (e) {
      toast((e as Error).message, "danger");
    }
  };
  return (
    <div>
      <form className="hexhead" style={{ paddingTop: 8 }} onSubmit={(e) => { e.preventDefault(); void add(); }}>
        <input placeholder="main, *0x401196, vuln.c:7 …" value={loc} onChange={(e) => setLoc(e.target.value)} aria-label="New breakpoint" />
      </form>
      {bps.length === 0 && <div className="empty">No breakpoints.</div>}
      {bps.map((b) => (
        <div key={b.number} className="row">
          <input type="checkbox" checked={b.enabled} aria-label={`Enable breakpoint ${b.number}`}
            onChange={() => bridge.call("bp.toggle", { number: b.number })} />
          <span className="c-muted">#{b.number}</span>
          <span className="grow">{b.location ?? b.expression}</span>
          <span className="c-muted">{b.addrs[0] ?? ""}</span>
          <span className="c-muted">{b.hits} hit{b.hits === 1 ? "" : "s"}</span>
          <button className="iconbtn" onClick={() => bridge.call("bp.remove", { number: b.number })} aria-label={`Delete breakpoint ${b.number}`}>✕</button>
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- telescope at an address

export function TelescopeView({ expr }: { expr: string }) {
  const stopId = useStopId();
  const [rows, setRows] = useState<TeleRow[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (stopId < 0) return;
    let live = true;
    bridge.call<{ rows: TeleRow[] }>("telescope", { addr: expr, count: 32 }).then((r) => live && (setRows(r.rows), setErr(null)), (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [expr, stopId]);
  return err ? <div className="err">{err}</div> : rows ? <TeleRows rows={rows} stopId={stopId} /> : <div className="empty">…</div>;
}
