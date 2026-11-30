// Format string kit (bridge core_plugins/fmt.py): printf calls whose format isn't a constant,
// the argument slots %N$p at such a call (your input, the canary, libc/binary/stack pointers),
// a leak-string builder, and %n writes with pwntools' fmtstr_payload.

import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { appendToScript } from "../lib/exploit";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { focusCode, toast } from "../state/ui";
import { Pointer } from "../components/common";

interface Site { fn: string; addr: string; where: string; func: string; format: string; why: string; text: string | null; suspicious: boolean }
interface Slot { n: number; where: string; value: string | null; kind: string; label: string; input?: boolean }
interface At { fn: string; format: { addr: string | null; text: string | null; region: string | null; section: string | null }; slots: Slot[]; input_at: number | null; canary: string | null; dangerous: boolean }

const CHIP_KINDS = ["canary", "libc", "binary", "stack", "heap"];

export function FmtView() {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const bridgeUp = useStore(app, (s) => s.bridgeUp);
  const [sites, setSites] = useState<Site[] | null>(null);
  const [at, setAt] = useState<At | null>(null);
  const [atErr, setAtErr] = useState<string | null>(null);
  const [leak, setLeak] = useState("");
  useEffect(() => {
    if (!bridgeUp) return;
    void bridge.call<{ sites: Site[] }>("fmt.sites", {}, 60_000).then((r) => setSites(r.sites), () => {});
  }, [bridgeUp]);
  useEffect(() => {
    if (stopId < 0) return;
    let live = true;
    void bridge.call<At>("fmt.at", { count: 48 }).then((r) => { if (live) { setAt(r); setAtErr(null); } }, (e) => { if (live) { setAt(null); setAtErr(e.message); } });
    return () => { live = false; };
  }, [stopId]);

  const firstOf = (k: string) => at?.slots.find((s) => s.kind === k);
  return (
    <div className="fmt" data-testid="fmt">
      <div className="section">printf calls in this binary</div>
      {!sites ? <div className="empty">Scanning…</div> : !sites.length ? <div className="empty">No printf-family calls.</div> : (
        <table className="grid fmt-sites" data-testid="fmt-sites">
          <tbody>
            {sites.map((s) => (
              <tr key={s.addr} className={s.suspicious ? "bad" : ""} data-format={s.format}>
                <td className="mono"><button className="linkbtn" onClick={() => focusCode(s.addr)}>{s.where}</button></td>
                <td className="mono">{s.fn}</td>
                <td>{s.suspicious ? <b className="c-danger">format from {s.format === "stack" ? "a stack buffer" : "data"}</b> : s.format === "const" ? <span className="c-muted">constant{s.text ? ` "${s.text.slice(0, 30)}"` : ""}</span> : <span className="c-warn">{s.why}</span>}</td>
                <td>{s.suspicious && <button className="tbtn" onClick={() => void bridge.call("bp.add", { location: `*${s.addr}` }).then(() => toast(`Breakpoint at ${s.where}`), (e) => toast(e.message, "danger"))}>break here</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div className="section">at this call</div>
      {!at ? <div className="empty" data-testid="fmt-at-empty">{atErr ?? "Shows up when stopped at a printf call (break on one above, then send your input)."}</div> : (
        <div data-testid="fmt-at">
          <div className="fmt-summary">
            <span className="mono">{at.fn}(</span><span className="mono fmt-text">"{(at.format.text ?? "").replace(/\n/g, "\\n")}"</span><span className="mono">)</span>
            <span className="c-muted"> · format in {at.format.region ?? at.format.section ?? "?"}{at.dangerous ? " (writable: yours)" : ""}</span>
          </div>
          <div className="fmt-chips">
            {at.input_at !== null && <span className="chip on" data-testid="fmt-input-at">your input: %{at.input_at}$p</span>}
            {CHIP_KINDS.map((k) => { const s = firstOf(k); return s ? <button key={k} className="chip" onClick={() => setLeak((x) => x + (x ? "." : "") + `%${s.n}$p`)} title={`${s.value} ${s.label}`}>{k}: %{s.n}$p</button> : null; })}
          </div>
          <table className="grid fmt-slots">
            <thead><tr><th>%N$p</th><th>where</th><th>value</th><th>what</th><th /></tr></thead>
            <tbody>
              {at.slots.map((s) => (
                <tr key={s.n} className={`k-${s.kind} ${s.input ? "input" : ""}`} data-n={s.n}>
                  <td className="mono b">%{s.n}$p</td>
                  <td className="mono c-muted">{s.where}</td>
                  <td className="mono">{s.value && s.kind !== "value" ? <Pointer addr={s.value}>{s.value}</Pointer> : s.value}</td>
                  <td>{s.input ? <b className="c-accent">your input</b> : s.kind === "canary" ? <b className="c-warn">canary</b> : <span className="c-muted">{s.kind !== "value" ? `${s.kind} ` : ""}{s.label}</span>}</td>
                  <td><button className="iconbtn" title="Add to the leak string" onClick={() => setLeak((x) => x + (x ? "." : "") + `%${s.n}$p`)}>＋</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="fmt-leak">
            <input value={leak} onChange={(e) => setLeak(e.target.value)} placeholder="leak string: click ＋ on rows (e.g. %25$p.%29$p)" aria-label="Leak string" spellCheck={false} data-testid="fmt-leak" />
            <button className="tbtn" disabled={!leak} onClick={() => { appendToScript(`sendline(b"${leak}")\nleaks = [int(x, 16) for x in recvline().strip().split(b".")]`); toast("Added to the script"); }}>add to script</button>
          </div>
        </div>
      )}
      <FmtWriter offset={at?.input_at ?? null} />
    </div>
  );
}

function FmtWriter({ offset }: { offset: number | null }) {
  const addrSize = useStore(app, (s) => s.hello?.arch.ptrsize ?? 8);
  const [off, setOff] = useState("");
  const [rows, setRows] = useState<[string, string][]>([["", ""]]);
  const [written, setWritten] = useState("0");
  const [size, setSize] = useState("byte");
  const [res, setRes] = useState<{ hex: string; repr: string; length: number; note: string | null } | null>(null);
  const [built, setBuilt] = useState<Record<string, string>>({});
  useEffect(() => { if (offset !== null && !off) setOff(String(offset)); }, [offset, off]);
  const resolve = async (x: string) => (/^(0x[0-9a-f]+|\d+)$/i.test(x.trim()) ? x.trim() : (await bridge.call<{ addr: string }>("addr.resolve", { expr: x.trim() })).addr);
  const build = async () => {
    try {
      const writes: Record<string, string> = {};
      for (const [a, v] of rows) if (a.trim() && v.trim()) writes[await resolve(a)] = await resolve(v);
      setRes(await bridge.call("fmt.payload", { offset: Number(off), writes, written: Number(written) || 0, size }));
      setBuilt(writes);
    } catch (e) { toast((e as Error).message, "danger"); }
  };
  const toScript = () => {
    // The resolved addresses from the last build (`&target` → 0x404040), as in the preview.
    const w = Object.entries(built).map(([a, v]) => `${a}: ${v}`).join(", ");
    appendToScript(`from pwnlib.fmtstr import fmtstr_payload\nfrom pwnlib.context import context\ncontext.arch = "${addrSize === 4 ? "i386" : "amd64"}"\npayload = fmtstr_payload(${off}, {${w}}, numbwritten=${Number(written) || 0}, write_size="${size}")\nsendline(payload)`);
    toast("Added to the script");
  };
  return (
    <div className="fmt-writer" data-testid="fmt-writer">
      <div className="section">write with %n</div>
      <div className="fmt-wrow">
        <label>offset <input value={off} onChange={(e) => setOff(e.target.value)} style={{ width: 50 }} data-testid="fmtw-offset" /></label>
        <label>printed before <input value={written} onChange={(e) => setWritten(e.target.value)} style={{ width: 50 }} /></label>
        <span className="seg">{["byte", "short", "int"].map((s) => <button key={s} className={size === s ? "on" : ""} onClick={() => setSize(s)}>{s}</button>)}</span>
      </div>
      {rows.map(([a, v], i) => (
        <div key={i} className="fmt-wrow">
          <input value={a} onChange={(e) => setRows(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} placeholder="where: 0x404040, &target, exit@got" data-testid={`fmtw-addr-${i}`} spellCheck={false} />
          <span>=</span>
          <input value={v} onChange={(e) => setRows(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))} placeholder="value: 0x1337, win" data-testid={`fmtw-val-${i}`} spellCheck={false} />
        </div>
      ))}
      <div className="fmt-wrow">
        <button className="tbtn" onClick={() => setRows([...rows, ["", ""]])}>+ write</button>
        <button className="tbtn primary" onClick={build} disabled={!off} data-testid="fmtw-build">Build payload</button>
        {res && <button className="tbtn" onClick={toScript}>add to script</button>}
      </div>
      {res && (
        <div className="fmt-out" data-testid="fmtw-out">
          <div className="c-muted">{res.length} bytes{res.note ? <span className="c-danger"> · {res.note}</span> : null}</div>
          <pre className="mono">{res.repr}</pre>
        </div>
      )}
    </div>
  );
}
