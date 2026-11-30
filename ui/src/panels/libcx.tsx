// one_gadget with its conditions checked against the registers at this stop, and libc
// identification from leaked addresses (bridge core_plugins/libcx.py).

import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { toast } from "../state/ui";
import { Pointer } from "../components/common";
import { appendToScript } from "../lib/exploit";

interface OGCheck { text: string; state: "ok" | "fail" | "unknown" }
interface OGRow { offset: string; addr: string | null; call: string; checks: OGCheck[]; verdict: "ok" | "fail" | "unknown" }
interface OGList { path: string; base: string | null; live: boolean; gadgets: OGRow[]; pc: string | null; tool: string | null }

const MARK = { ok: "✓", fail: "✗", unknown: "?" } as const;

export function OneGadgetTab() {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const [level, setLevel] = useState(0);
  const [r, setR] = useState<OGList | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setErr(null);
    void bridge.call<OGList>("onegadget.list", { level }, 120_000).then((x) => live && setR(x), (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [stopId, level]);
  if (err) return <div className="err" data-testid="og-error">{err}</div>;
  if (!r) return <div className="empty">Running one_gadget…</div>;
  const works = r.gadgets.filter((g) => g.verdict === "ok").length;
  return (
    <div className="og" data-testid="onegadget">
      <div className="section og-head">
        <span className="mono">{r.path.split("/").pop()}</span>
        {r.live ? <span className="c-muted"> · checked at pc {r.pc}: <b className={works ? "c-ok" : "c-muted"}>{works} of {r.gadgets.length} work right now</b></span>
          : <span className="c-muted"> · start the program and stop where you'd jump, to check the conditions live</span>}
        <span className="spacer" />
        <label className="c-muted" title="one_gadget --level 1: more candidates, harder conditions">
          <input type="checkbox" checked={level > 0} onChange={() => setLevel(level ? 0 : 1)} /> more (level 1)</label>
      </div>
      {!r.gadgets.length && <div className="empty" data-testid="og-none">one_gadget found no gadgets in this libc (newer glibc builds often have none). Use a ROP chain to system("/bin/sh") instead.</div>}
      {r.gadgets.map((g) => (
        <div key={g.offset} className={`og-row v-${g.verdict}`} data-verdict={g.verdict}>
          <div className="og-top">
            <span className={`og-v v-${g.verdict}`}>{r.live ? MARK[g.verdict] : "·"}</span>
            <span className="mono">{g.addr ? <Pointer addr={g.addr} kind="code">{g.addr}</Pointer> : `libc + ${g.offset}`}</span>
            <span className="c-muted mono"> +{g.offset}</span>
            <span className="og-call mono">{g.call}</span>
            <button className="iconbtn" title="Add to the exploit script" onClick={() => {
              appendToScript(`one_gadget = libc_base + ${g.offset}  # ${g.call}`);
              toast("Added to the script");
            }}>＋</button>
          </div>
          {g.checks.map((c, i) => (
            <div key={i} className={`og-check s-${c.state}`}><span>{r.live ? MARK[c.state] : "·"}</span> <span className="mono">{c.text}</span></div>
          ))}
        </div>
      ))}
    </div>
  );
}

interface Match { path: string; base: string; version: string | null; useful: Record<string, string> }
interface RipMatch { id: string; buildid: string; download: string; symbols: Record<string, string> }

export function IdentifyTab() {
  const [rows, setRows] = useState<[string, string][]>([["puts", ""], ["printf", ""]]);
  const [dir, setDir] = useState(() => { try { return localStorage.getItem("itt.libc.dir") ?? ""; } catch { return ""; } });
  const [res, setRes] = useState<{ matches: Match[]; checked: number } | null>(null);
  const [rip, setRip] = useState<RipMatch[] | null>(null);
  const leaks = Object.fromEntries(rows.filter(([n, v]) => n.trim() && v.trim()).map(([n, v]) => [n.trim(), v.trim()]));
  const set = (i: number, k: 0 | 1, v: string) => setRows(rows.map((r, j) => (j === i ? (k === 0 ? [v, r[1]] : [r[0], v]) : r)));
  const local = async () => {
    try { localStorage.setItem("itt.libc.dir", dir); } catch { /* private */ }
    try { setRes(await bridge.call("libc.identify", { leaks, dir: dir || null }, 60_000)); } catch (e) { toast((e as Error).message, "danger"); }
  };
  const online = async () => {
    try { setRip((await bridge.call<{ matches: RipMatch[] }>("libc.rip", { leaks }, 30_000)).matches); } catch (e) { toast((e as Error).message, "danger"); }
  };
  return (
    <div className="ident" data-testid="identify">
      <div className="section c-muted">Leaked addresses of libc symbols (from the target): the libc where they all give one page-aligned base is the one.</div>
      <table className="grid">
        <tbody>
          {rows.map(([n, v], i) => (
            <tr key={i}>
              <td><input value={n} onChange={(e) => set(i, 0, e.target.value)} placeholder="symbol" aria-label={`Symbol ${i + 1}`} data-testid={`id-sym-${i}`} spellCheck={false} /></td>
              <td><input value={v} onChange={(e) => set(i, 1, e.target.value)} placeholder="0x7f…" aria-label={`Leaked address ${i + 1}`} data-testid={`id-leak-${i}`} spellCheck={false} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="section ident-bar">
        <button className="tbtn" onClick={() => setRows([...rows, ["", ""]])}>+ symbol</button>
        <input value={dir} onChange={(e) => setDir(e.target.value)} placeholder="folder of more libcs (optional, e.g. ~/libc-database/libs)" aria-label="Libc folder" spellCheck={false} />
        <button className="tbtn primary" disabled={!Object.keys(leaks).length} onClick={local} data-testid="id-local">Match local libcs</button>
        <button className="tbtn" disabled={!Object.keys(leaks).length} onClick={online} data-testid="id-online"
          title="Asks libc.rip (online). Sends the symbol names and the low 12 bits of each address, nothing else.">Search libc.rip ↗</button>
      </div>
      {res && (
        <div data-testid="id-results">
          <div className="section c-muted">{res.matches.length ? `${res.matches.length} match${res.matches.length > 1 ? "es" : ""}` : "no match"} among {res.checked} local libcs</div>
          {res.matches.map((m) => (
            <div key={m.path} className="id-match">
              <div><b className="mono">{m.path}</b> <span className="c-muted">{m.version}</span></div>
              <div className="mono">base <Pointer addr={m.base}>{m.base}</Pointer>
                {Object.entries(m.useful).map(([k, v]) => <span key={k} className="c-muted"> · {k} {v}</span>)}
                <button className="iconbtn" title="Add libc_base to the script" onClick={() => { appendToScript(`libc_base = ${m.base}  # ${m.path.split("/").pop()}`); toast("Added to the script"); }}>＋</button>
              </div>
            </div>
          ))}
        </div>
      )}
      {rip && (
        <div data-testid="id-rip">
          <div className="section c-muted">libc.rip: {rip.length} candidate{rip.length === 1 ? "" : "s"}</div>
          {rip.map((m) => (
            <div key={m.id} className="id-match">
              <div><b className="mono">{m.id}</b> <a href={m.download} target="_blank" rel="noreferrer">download</a></div>
              <div className="mono c-muted">{Object.entries(m.symbols).map(([k, v]) => `${k} ${v}`).join(" · ")}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
