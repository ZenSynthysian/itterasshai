// Heap map: every chunk in address order, drawn to (log) scale and coloured by state, with
// arrows for free lists (safe-linking undone), problems (misaligned next, double free, broken
// chains) and what changed at each stop. Plus a safe-linking calculator.

import { useEffect, useMemo, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { Pointer } from "../components/common";

interface BinRef { bin: string; size: string; index: number }
interface MapChunk {
  addr: string; user: string; size: string; flags: number; status: string; bins: BinRef[]; preview: string; ascii: string;
  fd_raw?: string; fd?: string; bk?: string; next?: string; mangled?: boolean; bad?: string; next_out?: boolean;
}
interface HEvent { kind: string; chunk: string; size?: string; from?: string; to?: string; bin?: string | null }
interface HeapMapSlice {
  state: string; heap?: { start: string; end: string }; chunks?: MapChunk[]; total?: number; ptr?: number; safe_linking?: boolean;
  problems?: { kind: string; chunk: string | null; detail: string }[]; history?: { stop_id: number; events: HEvent[] }[]; warning?: string | null;
}

const ROW_MIN = 26, ROW_MAX = 84;
function rowHeight(size: number) {
  return Math.round(Math.min(ROW_MAX, Math.max(ROW_MIN, ROW_MIN + 9 * Math.log2(Math.max(1, size / 0x20)))));
}
const STATUS_LABEL: Record<string, string> = { used: "in use", top: "top", tcache: "tcache", fast: "fastbin", unsorted: "unsorted", small: "smallbin", large: "largebin", free: "free" };

export function useUserPtrMode(): [boolean, (on: boolean) => void] {
  const [mem, setMemState] = useState(() => { try { return localStorage.getItem("itt.heap.mem") === "1"; } catch { return false; } });
  const set = (on: boolean) => { setMemState(on); try { localStorage.setItem("itt.heap.mem", on ? "1" : "0"); } catch { /* private */ } };
  return [mem, set];
}

export function HeapMapView() {
  const hm = useStore(app, (s) => s.slices.heapmap as HeapMapSlice | undefined);
  const state = useStore(app, (s) => s.state);
  const bridgeUp = useStore(app, (s) => s.bridgeUp);
  const [mem, setMem] = useUserPtrMode();
  const [calc, setCalc] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  useEffect(() => {
    if (!bridgeUp) return;
    void bridge.call("slices.want", { slice: "heapmap", on: true }).catch(() => {});
    return () => { void bridge.call("slices.want", { slice: "heapmap", on: false }).catch(() => {}); };
  }, [bridgeUp]);

  const chunks = hm?.chunks ?? [];
  const ptr = hm?.ptr ?? 8;
  const show = (c: MapChunk) => (mem ? c.user : c.addr);
  const layout = useMemo(() => {
    let y = 0;
    const pos = new Map<string, { y: number; h: number }>();
    for (const c of chunks) { const h = rowHeight(parseInt(c.size, 16)); pos.set(c.addr, { y, h }); y += h + 2; }
    return { pos, height: y };
  }, [chunks]);
  const problemAt = new Map((hm?.problems ?? []).filter((p) => p.chunk).map((p) => [p.chunk!, p]));

  if (!hm) return <div className="empty">{state === "stopped" ? "Reading the heap…" : "The heap shows up when the program is stopped."}</div>;
  if (hm.state !== "ok") return <div className="empty" data-testid="heapmap-empty">No heap yet: malloc hasn't been called.</div>;

  // Free-list arrows in the left gutter: from a chunk to its (unmangled) next.
  const arrows = chunks.filter((c) => c.next && layout.pos.has(c.next)).map((c, i) => {
    const a = layout.pos.get(c.addr)!, b = layout.pos.get(c.next!)!;
    const y1 = a.y + a.h / 2, y2 = b.y + b.h / 2;
    const x = 34 - (i % 4) * 7 - Math.min(14, Math.abs(y2 - y1) / 40);
    return { key: c.addr, d: `M 40 ${y1} C ${x} ${y1}, ${x} ${y2}, 40 ${y2}`, sel: sel === c.addr || sel === c.next, status: c.status };
  });

  return (
    <div className="heapmap" data-testid="heapmap">
      <div className="hm-bar">
        <span className="seg">
          <button className={mem ? "" : "on"} onClick={() => setMem(false)} title="Chunk header addresses (pwndbg's heap/bins)">chunk</button>
          <button className={mem ? "on" : ""} onClick={() => setMem(true)} data-testid="heapmap-mem" title={`What malloc returned: chunk + ${2 * ptr}`}>user ptr</button>
        </span>
        <span className="c-muted">{hm.total} chunks · {hm.heap?.start}–{hm.heap?.end}</span>
        <span className={`chip ${hm.safe_linking ? "" : "c-muted"}`} title="glibc ≥ 2.32 stores tcache/fastbin next as real ^ (address of the field >> 12); arrows show the real pointers">
          safe-linking {hm.safe_linking ? "on" : "off"}
        </span>
        <span className="grow" />
        <button className={`tbtn ${calc ? "on" : ""}`} onClick={() => setCalc(!calc)} data-testid="heapmap-calc-toggle">Safe-linking calc</button>
      </div>
      {calc && <SafeLinkCalc defaultPos={chunks.find((c) => c.mangled)?.user} />}
      {(hm.problems?.length ?? 0) > 0 && (
        <div className="hm-problems" data-testid="heapmap-problems">
          {hm.problems!.map((p, i) => (
            <div key={i} className="c-danger" onClick={() => p.chunk && setSel(p.chunk)}><b>{p.kind}</b> {p.detail}</div>
          ))}
        </div>
      )}
      {hm.warning && <div className="err">{hm.warning}</div>}
      <div className="hm-body">
        <div className="hm-map" style={{ height: layout.height }}>
          <svg className="hm-arrows" width={44} height={layout.height}>
            <defs><marker id="hm-head" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L8 4 L0 8 z" fill="currentColor" /></marker></defs>
            {arrows.map((a) => <path key={a.key} d={a.d} className={`hm-arrow s-${a.status} ${a.sel ? "sel" : ""}`} markerEnd="url(#hm-head)" />)}
          </svg>
          {chunks.map((c) => {
            const p = layout.pos.get(c.addr)!;
            const size = parseInt(c.size, 16);
            const bad = problemAt.get(c.addr);
            return (
              <div key={c.addr} className={`hm-chunk s-${c.status} ${sel === c.addr ? "sel" : ""} ${bad ? "bad" : ""}`} style={{ top: p.y, height: p.h }}
                data-chunk={c.addr} data-status={c.status} onClick={() => setSel(sel === c.addr ? null : c.addr)}>
                <div className="hm-addr"><Pointer addr={show(c)} kind="heap">{show(c)}</Pointer></div>
                <div className="hm-size">{c.size}<span className="c-muted">{c.flags & 1 ? " P" : ""}{c.flags & 2 ? " M" : ""}{c.flags & 4 ? " A" : ""}</span></div>
                <div className="hm-state">{STATUS_LABEL[c.status] ?? c.status}{c.bins[0] ? <span className="c-muted"> [{c.bins[0].size}] #{c.bins[0].index}</span> : null}</div>
                <div className="hm-data">
                  {c.status === "top" ? <span className="c-muted">{size.toLocaleString()} bytes left</span>
                    : c.fd_raw !== undefined ? (
                      <span>next {c.mangled ? <><span className="c-muted">{c.fd_raw} →</span> </> : null}
                        {c.fd && c.fd !== "0x0" ? <Pointer addr={c.fd} kind="heap">{c.fd}</Pointer> : "NULL"}
                        {c.next_out ? <span className="c-warn"> outside the heap</span> : null}
                        {c.bk ? <span className="c-muted"> · bk {c.bk}</span> : null}
                        {bad ? <span className="c-danger"> ✗ {bad.kind}</span> : null}
                      </span>
                    ) : <span className="c-muted mono">{c.preview} <span className="hm-ascii">{c.ascii}</span></span>}
                </div>
              </div>
            );
          })}
        </div>
        <HeapHistory hm={hm} mem={mem} ptr={ptr} />
      </div>
    </div>
  );
}

function HeapHistory({ hm, mem, ptr }: { hm: HeapMapSlice; mem: boolean; ptr: number }) {
  const shown = (a: string) => (mem ? "0x" + (BigInt(a) + BigInt(2 * ptr)).toString(16) : a);
  return (
    <div className="hm-history" data-testid="heapmap-history">
      <div className="section">changes</div>
      {!hm.history?.length ? <div className="empty" style={{ padding: 8 }}>malloc/free between stops show up here</div>
        : hm.history.map((h) => (
          <div key={h.stop_id} className="hm-hist">
            <div className="c-muted">stop #{h.stop_id}</div>
            {h.events.map((e, i) => (
              <div key={i} className={`ev ev-${e.kind}`}>
                <b>{e.kind}</b> <Pointer addr={shown(e.chunk)} kind="heap">{shown(e.chunk)}</Pointer>
                {e.size ? <span className="c-muted"> {e.size}</span> : null}
                {e.kind === "free" && e.bin ? <span> → {e.bin}</span> : e.kind === "move" ? <span> {e.from} → {e.bin ?? e.to}</span>
                  : e.kind === "malloc" && e.from ? <span className="c-muted"> from {e.from}</span>
                  : e.kind === "lost" ? <span className="c-danger"> still in {e.from}, unreachable (broken chain)</span> : null}
              </div>
            ))}
          </div>
        ))}
    </div>
  );
}

// ---------------------------------------------------------------- safe-linking calculator

const big = (s: string): bigint | null => { try { const t = s.trim(); return t ? BigInt(t.startsWith("0x") || /[a-f]/i.test(t) ? (t.startsWith("0x") ? t : "0x" + t) : t) : null; } catch { return null; } };
const hex = (n: bigint) => "0x" + n.toString(16);

export function SafeLinkCalc({ defaultPos }: { defaultPos?: string }) {
  const [leak, setLeak] = useState("");
  const [pos, setPos] = useState(defaultPos ?? "");
  const [target, setTarget] = useState("");
  const L = big(leak), P = big(pos), T = big(target);
  const real = L !== null && P !== null ? L ^ (P >> 12n) : null;
  const mangled = T !== null && P !== null ? T ^ (P >> 12n) : null;
  return (
    <div className="slcalc" data-testid="safelink-calc">
      <label>leaked value <input value={leak} onChange={(e) => setLeak(e.target.value)} placeholder="0x4056a5" data-testid="slc-leak" spellCheck={false} /></label>
      <label title="Where the pointer is stored: the freed chunk's user pointer">stored at <input value={pos} onChange={(e) => setPos(e.target.value)} placeholder="0x4052d0 (that chunk's user ptr)" data-testid="slc-pos" spellCheck={false} /></label>
      <label title="Where you want malloc to return (tcache poisoning)">poison to <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="0x404040" data-testid="slc-target" spellCheck={false} /></label>
      <div className="slc-out">
        {L !== null && (
          <div data-testid="slc-base">if it's the <i>last</i> entry (next = NULL): heap base ≈ <b>{hex(L << 12n)}</b> <span className="c-muted">(leak &lt;&lt; 12; needs no address)</span></div>
        )}
        {real !== null && (
          <div data-testid="slc-real">real pointer = leak ^ (pos &gt;&gt; 12) = <b>{hex(real)}</b>
            {real % 16n ? <span className="c-danger"> not 16-aligned: wrong pos?</span> : <span className="c-ok"> aligned ✓</span>}</div>
        )}
        {mangled !== null && (
          <div data-testid="slc-mangled">write <b>{hex(mangled)}</b> into the chunk at {hex(P!)} to make malloc return {hex(T!)}
            {T! % 16n ? <span className="c-danger"> — {hex(T!)} isn't 16-aligned: malloc aborts ("unaligned tcache chunk")</span> : null}</div>
        )}
        {L === null && T === null && <div className="c-muted">Stored = real ^ (address of the field &gt;&gt; 12). A leak from the last chunk in a bin is just its address &gt;&gt; 12.</div>}
      </div>
    </div>
  );
}
