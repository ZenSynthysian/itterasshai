// Floating windows: Variables (frame layout + globals), Functions, Key check.

import { useEffect, useMemo, useState } from "react";
import { bridge } from "../lib/conn";
import { funcs, loadFunctions } from "../lib/funcs";
import { fuzzyScore } from "../lib/fuzzy";
import { SHORTCUTS, setKeyProbe } from "../lib/keys";
import { createStore, useStore } from "../lib/store";
import type { FrameSlice, FrameVar, GlobalVar, VarUse } from "../lib/types";
import { app, sliceAt } from "../state/app";
import { focusCode, openWindow, showCode, toast, ui } from "../state/ui";
import { Ansi, Pointer, Tabs } from "../components/common";
import { openInspect } from "./InspectView";

const hex = (n: number | null | undefined) => (n === null || n === undefined ? "?" : "0x" + n.toString(16));

/** Subscribe to a lazy slice while mounted (re-sent after a reconnect). */
function useWant(slice: string) {
  const up = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    if (!up) return;
    void bridge.call("slices.want", { slice, on: true }).catch(() => {});
    return () => { void bridge.call("slices.want", { slice, on: false }).catch(() => {}); };
  }, [up, slice]);
}

// ---------------------------------------------------------------- Variables

// What the Variables window shows: a frame of the backtrace, or any function by name.
export const varsTarget = createStore<{ level: number | null; func: string | null }>({ level: 0, func: null });

/** Show a frame's variables (Backtrace click) or any function's (Ctrl+K → vars <fn>). */
export function showVars(target: { level?: number; func?: string }) {
  const t = { level: target.func ? null : target.level ?? 0, func: target.func ?? null };
  varsTarget.set(t);
  void bridge.call("frame.target", t.func ? { func: t.func } : { level: t.level }).catch((e) => toast(e.message, "danger"));
  openWindow("vars");
}

function TargetPicker({ f }: { f: FrameSlice }) {
  const frames = useStore(app, (s) => sliceAt(s, "backtrace")?.frames ?? []);
  const t = useStore(varsTarget, (s) => s);
  const list = useStore(funcs, (s) => s.list);
  const [other, setOther] = useState(false);
  const [fn, setFn] = useState("");
  useEffect(() => { void loadFunctions(); }, []);
  // From what is actually shown (a picked frame may have returned since: back to #0).
  const value = f.kind === "static" ? "func" : String(f.level ?? 0);
  return (
    <div className="vars-target">
      <select value={other ? "func" : value} data-testid="vars-target" aria-label="Whose variables"
        onChange={(e) => {
          if (e.target.value === "func") { setOther(true); return; }
          setOther(false);
          showVars({ level: Number(e.target.value) });
        }}>
        {frames.map((fr) => <option key={fr.level} value={fr.level}>#{fr.level} {fr.sym?.split("+")[0] ?? fr.pc}{fr.level === 0 ? " (pc)" : ""}</option>)}
        <option value="func">{t.func ? `${t.func} (function)` : "Another function…"}</option>
      </select>
      {(other || t.func) && (
        <form onSubmit={(e) => { e.preventDefault(); if (fn.trim()) { showVars({ func: fn.trim() }); setOther(false); } }}>
          <input list="vars-fns" value={fn} onChange={(e) => setFn(e.target.value)} placeholder="function: vuln, pwnme, 0x401196" autoFocus={other}
            aria-label="Function" data-testid="vars-func" />
          <datalist id="vars-fns">{(list ?? []).filter((x) => x.kind === "user").map((x) => <option key={x.addr} value={x.name} />)}</datalist>
        </form>
      )}
      <span className={`chip ${f.kind === "static" ? "" : "on"}`} data-testid="vars-kind">{f.kind === "static" ? "static layout" : `live · frame #${f.level}`}</span>
      {f.note && <span className="c-muted">{f.note}</span>}
    </div>
  );
}

export function VarsView() {
  useWant("frame");
  const f = useStore(app, (s) => sliceAt(s, "frame")) as FrameSlice | undefined;
  const state = useStore(app, (s) => s.state);
  const err = useStore(app, (s) => s.meta.frame?.error);
  const [tab, setTab] = useState<"frame" | "globals">("frame");
  if (err) return <div className="err">variables: {err}</div>;
  if (!f) return <div className="empty">{state === "stopped" ? "Reading the frame…" : "Variables show up when the program is stopped."}</div>;
  return (
    <div className="vars" data-testid="vars">
      <Tabs tabs={[["frame", `Frame · ${f.function ?? "?"}`], ["globals", `Globals · ${f.globals.vars.filter((g) => !g.crt).length}`]]}
        active={tab} onChange={setTab} meta={tab === "frame" ? f.source : "main binary"} />
      {tab === "frame" ? <><TargetPicker f={f} /><FrameTab f={f} /></> : <GlobalsTab g={f.globals} uses={f.global_uses} fn={f.function} />}
    </div>
  );
}

const rel = (off: number) => `rbp${off < 0 ? "-" : "+"}${hex(Math.abs(off))}`;

const ACCESS: Record<VarUse["access"], string> = { read: "read", write: "write", "read+write": "read+write", addr: "address taken" };

function UsesChip({ name, uses, open, onToggle }: { name: string; uses: VarUse[]; open: boolean; onToggle: () => void }) {
  if (!uses.length) return <span className="c-muted" title="not referenced through rbp in this function">—</span>;
  const w = uses.filter((u) => u.access !== "read").length;
  return (
    <button className={`chip uses ${open ? "on" : ""}`} onClick={onToggle} data-uses={name}
      title={`${uses.length} use${uses.length === 1 ? "" : "s"}: ${w} write/address, ${uses.length - w} read. Click for the lines.`}>
      {uses.length}× {open ? "▴" : "▾"}
    </button>
  );
}

function UsesRows({ uses, cols }: { uses: VarUse[]; cols: number }) {
  return (
    <tr className="uses-row"><td colSpan={cols}>
      <div className="uses-list" data-testid="var-uses">
        {uses.map((u) => (
          <button key={u.addr} className="use" onClick={() => focusCode(u.addr)} title="Show this instruction in Disassembly" data-use={u.addr}>
            <span className={`acc acc-${u.access.replace("+", "")}`}>{ACCESS[u.access]}</span>
            {u.line !== undefined ? <span className="ln">line {u.line}</span> : null}
            <span className="mono src">{u.text ?? ""}</span>
            <span className="mono c-muted">{u.sym ?? u.addr} · {u.insn}</span>
          </button>
        ))}
      </div>
    </td></tr>
  );
}

function FrameTab({ f }: { f: FrameSlice }) {
  const [open, setOpen] = useState<string | null>(null);
  const ret = f.saved_rip ? BigInt(f.saved_rip) : null;
  const statics = f.kind === "static";
  const rows: { key: string; label: string; v?: FrameVar; addr: string | null; end: string | null; size: number | null; cls: string; value: React.ReactNode; range?: string }[] = [];
  if (f.saved_rip) rows.push({ key: "rip", label: "saved rip", addr: f.saved_rip, end: hex(Number(ret! + 8n)), size: 8, cls: "ret",
    value: f.ret_value ? <Pointer addr={f.ret_value} kind="code">{f.ret_value}</Pointer> : null });
  else if (statics) rows.push({ key: "rip", label: "saved rip", addr: null, end: null, size: 8, cls: "ret", value: null, range: `${rel(8)} … ${rel(16)}` });
  if (f.saved_rbp) rows.push({ key: "rbp", label: "saved rbp", addr: f.saved_rbp, end: hex(Number(BigInt(f.saved_rbp) + 8n)), size: 8, cls: "sbp", value: null });
  else if (statics) rows.push({ key: "rbp", label: "saved rbp", addr: null, end: null, size: 8, cls: "sbp", value: null, range: `${rel(0)} … ${rel(8)}` });
  for (const v of f.vars) {
    rows.push({ key: `v-${v.name}`, label: v.name, v, addr: v.addr, end: v.end, size: v.size, cls: v.kind,
      range: !v.addr && v.base === "rbp" && v.off !== undefined ? `${rel(v.off)} … ${rel(v.off + (v.size ?? 0))}` : undefined,
      value: v.value !== null ? <span className="val">{v.value}</span> : v.preview?.hex ? <span className="val mono">{v.preview.hex} <span className="c-muted">{v.preview.ascii}</span></span> : null });
  }
  return (
    <div className="pbody" style={{ paddingTop: 6 }}>
      {f.overflows.map((o) => (
        <div key={o.at + o.var} className={`ovf ${o.reaches_ret ? "danger" : o.overflow ? "warn" : ""}`} data-testid="overflow-hint">
          <b>{o.fn}</b> at <Pointer addr={o.at} kind="code">{o.at}</Pointer> writes {o.unbounded ? "an unbounded amount" : `${hex(o.len)} bytes`} into <b>{o.var}</b> ({hex(o.var_size)} bytes)
          {o.overflow && o.len !== null && <>: {hex(o.len - o.var_size)} past its end</>}
          {o.reaches_ret && o.to_ret !== null && <> · reaches the saved rip at <b>{o.var}+{hex(o.to_ret)}</b> (offset {o.to_ret})</>}
        </div>
      ))}
      {f.frame && (
        <div className="section">
          frame {f.frame.start}–{f.frame.end} · {hex(f.frame.size)} bytes · rsp {f.rsp} · rbp {f.rbp}
        </div>
      )}
      <table className="grid vtable" data-testid="frame-table">
        <thead><tr><th>name</th><th>type</th><th>range</th><th>size</th><th title="distance from the start of this variable to the saved return address">→ ret</th><th>used</th><th>value</th></tr></thead>
        <tbody>
          {rows.map((r) => [
            <tr key={r.key} className={`k-${r.cls} ${r.v?.changed ? "flash" : ""}`} data-var={r.label}>
              <td className="b">{r.label}{r.v?.static ? <span className="c-muted"> static</span> : null}
                {r.v && r.v.addr && r.v.type && /struct|union|\[|\*/.test(r.v.type) && (
                  <button className="iconbtn insp-btn" title={`Inspect ${r.label} (${r.v.type})`} aria-label={`Inspect ${r.label}`}
                    onClick={() => openInspect(r.v!.addr!, r.v!.type)}>⊕</button>
                )}</td>
              <td className="c-muted">{r.v ? (r.v.type ?? r.v.kind) : "frame"}{r.v?.off !== undefined && r.v.base && !statics ? <span> · {r.v.base}{r.v.off < 0 ? "-" : "+"}{hex(Math.abs(r.v.off))}</span> : null}</td>
              <td className="mono">{r.addr ? <><Pointer addr={r.addr} kind="stack">{r.addr}</Pointer>–{r.end}</> : r.range ? <span>{r.range}</span> : <span className="c-muted">register</span>}</td>
              <td>{r.size !== null ? hex(r.size) : "?"}</td>
              <td className={r.v?.to_ret !== null && r.v?.to_ret !== undefined ? "c-code" : "c-muted"}>{r.v?.to_ret !== null && r.v?.to_ret !== undefined ? `+${hex(r.v.to_ret)} (${r.v.to_ret})` : ""}</td>
              <td>{r.v?.uses ? <UsesChip name={r.label} uses={r.v.uses} open={open === r.label} onToggle={() => setOpen(open === r.label ? null : r.label)} /> : null}</td>
              <td className="grow">{statics && r.v ? <span className="c-muted">—</span> : r.value}</td>
            </tr>,
            open === r.label && r.v?.uses ? <UsesRows key={`${r.key}-uses`} uses={r.v.uses} cols={7} /> : null,
          ])}
        </tbody>
      </table>
      {f.vars.length === 0 && <div className="empty">No locals found {f.source.startsWith("no function bounds") ? "(stripped code: no function bounds)" : ""}.</div>}
      {f.source.startsWith("inferred from disassembly") && (
        <div className="foot c-muted">No debug info: slots come from [rbp-X]/[rsp+X] operands in this function; buffer sizes are the gap to the next slot.</div>
      )}
    </div>
  );
}

function GlobalsTab({ g, uses, fn }: { g: FrameSlice["globals"]; uses?: Record<string, VarUse[]>; fn: string | null }) {
  const [open, setOpen] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const rows: GlobalVar[] = g.vars.filter((v) => all || !v.crt);
  return (
    <div className="pbody" style={{ paddingTop: 6 }}>
      <div className="section secs">
        {g.sections.filter((s) => [".data", ".bss", ".rodata", ".got.plt"].includes(s.name)).map((s) => (
          <span key={s.name}><b>{s.name}</b> {s.start}–{s.end} ({hex(s.size)})</span>
        ))}
        <label className="c-muted"><input type="checkbox" checked={all} onChange={() => setAll(!all)} /> runtime/CRT symbols</label>
      </div>
      <table className="grid vtable" data-testid="globals-table">
        <thead><tr><th>name</th><th>section</th><th>range</th><th>size</th><th title={`uses in ${fn ?? "this function"}`}>used in {fn ?? "fn"}</th><th>value</th></tr></thead>
        <tbody>
          {rows.map((v) => [
            <tr key={v.addr + v.name} data-var={v.name}>
              <td className="b">{v.name}
                <button className="iconbtn insp-btn" title={`Inspect ${v.name}`} aria-label={`Inspect ${v.name}`}
                  onClick={() => openInspect(v.name, null)}>⊕</button></td>
              <td><span className={`chip s-${v.section.replace(/\./g, "")}`}>{v.section}</span></td>
              <td className="mono"><Pointer addr={v.addr} kind="data">{v.addr}</Pointer>–{v.end}</td>
              <td>{hex(v.size)}</td>
              <td>{uses?.[v.addr] ? <UsesChip name={v.name} uses={uses[v.addr]} open={open === v.name} onToggle={() => setOpen(open === v.name ? null : v.name)} /> : <span className="c-muted">—</span>}</td>
              <td className="grow">{v.chain ? <Ansi text={v.chain} /> : v.preview?.hex ? <span className="mono">{v.preview.hex} <span className="c-muted">{v.preview.ascii}</span></span> : null}</td>
            </tr>,
            open === v.name && uses?.[v.addr] ? <UsesRows key={`${v.addr}-uses`} uses={uses[v.addr]} cols={6} /> : null,
          ])}
        </tbody>
      </table>
      {rows.length === 0 && <div className="empty">No data symbols (stripped binary?).</div>}
    </div>
  );
}

// ---------------------------------------------------------------- Functions

export function FunctionsView() {
  const list = useStore(funcs, (s) => s.list);
  const pid = useStore(app, (s) => s.hello?.pid);
  const [q, setQ] = useState("");
  const [crt, setCrt] = useState(false);
  useEffect(() => { void loadFunctions(); }, [pid]);
  const rows = useMemo(() => {
    const xs = (list ?? []).filter((f) => crt || f.kind !== "crt");
    if (!q.trim()) return xs.sort((a, b) => (a.kind === "plt" ? 1 : 0) - (b.kind === "plt" ? 1 : 0));
    return xs.map((f) => ({ f, s: fuzzyScore(q, f.name) })).filter((x) => x.s >= 0).sort((a, b) => b.s - a.s).map((x) => x.f);
  }, [list, q, crt]);
  if (!list) return <div className="empty">Reading symbols…</div>;
  return (
    <div className="pbody" data-testid="functions">
      <form className="hexhead" style={{ paddingTop: 8 }} onSubmit={(e) => { e.preventDefault(); if (rows[0]) showCode(rows[0].addr); }}>
        <input autoFocus placeholder="filter functions…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter functions" />
        <label className="c-muted" style={{ fontSize: 11 }}><input type="checkbox" checked={crt} onChange={() => setCrt(!crt)} /> CRT</label>
      </form>
      {rows.map((f) => (
        <div key={f.addr + f.name} className="row fnrow" data-fn={f.name}>
          <span className={`chip k-${f.kind}`}>{f.kind}</span>
          <span className="grow b" role="button" tabIndex={0} onClick={() => showCode(f.addr)} onKeyDown={(e) => e.key === "Enter" && showCode(f.addr)}>{f.name}</span>
          <span className="c-muted">{f.size ? `${f.size} B` : ""}</span>
          <Pointer addr={f.addr} kind="code">{f.addr}</Pointer>
          <button className="iconbtn" title={`Breakpoint at ${f.name}`} aria-label={`Breakpoint at ${f.name}`}
            onClick={() => bridge.call("bp.add", { location: `*${f.addr}` }).then(() => toast(`Breakpoint at ${f.name}`), (e) => toast(e.message, "danger"))}>●</button>
        </div>
      ))}
      {list.length === 0 && <div className="empty">No symbols: the binary is stripped. Use @ addresses in Ctrl+K.</div>}
    </div>
  );
}

// ---------------------------------------------------------------- Key check

/** Which shortcuts reach the page in this browser? (Zen/Firefox take some F-keys and Alt combos.) */
export function KeyCheckView() {
  const [seen, setSeen] = useState<Record<string, number>>({});
  const [last, setLast] = useState<string>("");
  useEffect(() => {
    ui.set({ keyTest: true });
    setKeyProbe((k) => { setLast(k); setSeen((s) => ({ ...s, [k]: (s[k] ?? 0) + 1 })); });
    return () => { setKeyProbe(null); ui.set({ keyTest: false }); };
  }, []);
  return (
    <div className="pbody" data-testid="keycheck">
      <div className="section">Press each shortcut. Green = the page got it; still grey after pressing = the browser or desktop took it.
        Shortcuts don't run while this window is open. Alt W closes it.</div>
      <div className="section">last key: <b className="mono">{last || "—"}</b></div>
      <div className="keygrid">
        {SHORTCUTS.map(([k, what]) => (
          <div key={k} className={`keycell ${seen[k] ? "ok" : ""}`} data-key={k}>
            <span className="key">{k === " " ? "Space" : k.replace("Arrow", "")}</span><span className="c-muted">{what}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

