// Recon and leak arithmetic: checksec (status bar + Binary window), the GOT, the libc
// calculator, ROP gadgets, watch expressions. Bridge side: core_plugins/recon.py and watch.py.

import { useEffect, useMemo, useRef, useState } from "react";
import { bridge } from "../lib/conn";
import { IdentifyTab, OneGadgetTab } from "./libcx";
import { appendToScript, ensureScriptLoaded, xp } from "../lib/exploit";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { openWindow, toast } from "../state/ui";
import { Ansi, Pointer, Tabs } from "../components/common";

const hexAdd = (a: string, b: string) => "0x" + (BigInt(a) + BigInt(b)).toString(16);
const targetKey = () => app.get().hello?.target ?? app.get().hello?.file ?? "default";

async function copy(text: string, what = text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied ${what}`);
  } catch {
    toast("Clipboard not available here", "warn");
  }
}

function toScript(line: string) {
  appendToScript(line);
  openWindow("script");
  toast("Added to the exploit script");
}

/** A base the script needs (`libc_base`, `exe_base`): define it from this run if the script lacks it,
 * so the line works in GDB now and only that one line changes for the remote (a leak). */
function toScriptWithBase(baseName: string, baseValue: string | null, line: string) {
  ensureScriptLoaded();
  if (baseValue && !new RegExp(`^\\s*${baseName}\\s*=`, "m").test(xp.get().code)) {
    appendToScript(`${baseName} = ${baseValue}  # this run only (ASLR is off under GDB): compute it from a leak for the real target`);
  }
  appendToScript(line);
  openWindow("script");
  toast("Added to the exploit script");
}

function useWant(slice: string) {
  const up = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    if (!up) return;
    void bridge.call("slices.want", { slice, on: true }).catch(() => {});
    return () => { void bridge.call("slices.want", { slice, on: false }).catch(() => {}); };
  }, [up, slice]);
}

// ---------------------------------------------------------------- checksec

export interface Checksec {
  path: string; arch: string; bits: number; relro: "none" | "partial" | "full"; canary: boolean; nx: boolean;
  pie: boolean; static: boolean; stripped: boolean; fortify: string[]; rpath: string[];
}

let csCache: { key: string; p: Promise<Checksec> } | null = null;
export function useChecksec(): Checksec | null {
  const target = useStore(app, (s) => (s.bridgeUp ? s.hello?.target ?? s.hello?.file ?? null : null));
  const [cs, setCs] = useState<Checksec | null>(null);
  useEffect(() => {
    if (!target) return setCs(null);
    if (!csCache || csCache.key !== target) csCache = { key: target, p: bridge.call<Checksec>("bin.checksec") };
    let live = true;
    csCache.p.then((c) => live && setCs(c), () => { csCache = null; });
    return () => { live = false; };
  }, [target]);
  return cs;
}

/** One protection, worded for an attacker: "off" is the interesting state. */
function protections(c: Checksec) {
  return [
    { k: "NX", on: c.nx, offMeans: "stack is executable: shellcode works", onMeans: "no shellcode on the stack: ROP / ret2libc" },
    { k: "PIE", on: c.pie, offMeans: "code addresses are fixed: use gadgets and functions without a leak", onMeans: "code moves: leak a code address first" },
    { k: "Canary", on: c.canary, offMeans: "a stack overflow reaches the return address directly", onMeans: "leak or brute-force the canary before overwriting rip" },
    { k: "RELRO", on: c.relro === "full", label: c.relro === "full" ? "Full RELRO" : c.relro === "partial" ? "Partial RELRO" : "No RELRO",
      offMeans: "the GOT is writable: GOT overwrite works", onMeans: "the GOT is read-only" },
  ];
}

export function ChecksecChips() {
  const c = useChecksec();
  if (!c) return null;
  return (
    <button className="cschips" data-testid="checksec" onClick={() => openWindow("binary")} title="Protections (click: Binary window)">
      {protections(c).map((p) => (
        <span key={p.k} className={`cs ${p.on ? "on" : "off"}`} title={p.on ? p.onMeans : p.offMeans}>{p.label ?? p.k}{p.label ? "" : p.on ? " ✓" : " ✗"}</span>
      ))}
      {c.static && <span className="cs off">static</span>}
      {c.stripped && <span className="cs">stripped</span>}
    </button>
  );
}

// ---------------------------------------------------------------- Binary window: Protections | GOT | Libc

export function BinaryView() {
  const [tab, setTab] = useState<"prot" | "got" | "libc" | "og" | "ident">("prot");
  return (
    <div className="recon" data-testid="binary">
      <Tabs tabs={[["prot", "Protections"], ["got", "GOT"], ["libc", "Libc"], ["og", "one_gadget"], ["ident", "Which libc?"]]} active={tab} onChange={setTab} />
      <div className="pbody" style={{ paddingTop: 6 }}>
        {tab === "prot" && <ProtTab />}
        {tab === "got" && <GotTab />}
        {tab === "libc" && <LibcTab />}
        {tab === "og" && <OneGadgetTab />}
        {tab === "ident" && <IdentifyTab />}
      </div>
    </div>
  );
}

function ProtTab() {
  const c = useChecksec();
  if (!c) return <div className="empty">Reading the binary…</div>;
  return (
    <div data-testid="prot">
      <div className="section mono">{c.path} · {c.arch} · {c.static ? "static" : "dynamic"}{c.stripped ? " · stripped" : ""}</div>
      <table className="grid vtable">
        <tbody>
          {protections(c).map((p) => (
            <tr key={p.k}>
              <td className="b">{p.label ?? p.k}</td>
              <td className={p.on ? "c-ok" : "c-warn"}>{p.label ? "" : p.on ? "enabled" : "disabled"}</td>
              <td className="grow c-muted">{p.on ? p.onMeans : p.offMeans}</td>
            </tr>
          ))}
          {c.fortify.length > 0 && <tr><td className="b">Fortify</td><td className="c-ok">yes</td><td className="grow c-muted mono">{c.fortify.join(" ")}</td></tr>}
          {c.rpath.length > 0 && <tr><td className="b">RPATH</td><td className="c-warn">set</td><td className="grow c-muted mono">{c.rpath.join(":")}</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

interface GotEntry { name: string; slot: string; kind: string; value: string | null; target: string | null; state: string; writable: boolean | null; lib?: string }

function GotTab() {
  useWant("got");
  type Got = { entries: GotEntry[]; relro: string; pie?: boolean; base?: string | null };
  const got = useStore(app, (s) => s.slices.got as Got | undefined);
  const state = useStore(app, (s) => s.state);
  const [pre, setPre] = useState<Got | null>(null);
  useEffect(() => {
    if (state === "none" || state === "exited") void bridge.call("got.list").then(setPre, () => {});
  }, [state]);
  const g = got ?? pre;
  if (!g) return <div className="empty">Reading the GOT…</div>;
  return (
    <div data-testid="got">
      <div className="section">{g.entries.length} entries · {g.relro} RELRO{g.relro === "full" ? " (read-only after startup)" : g.relro ? " (writable)" : ""}
        {state !== "stopped" && <span className="c-muted"> · values appear when the program is stopped</span>}</div>
      <table className="grid vtable">
        <thead><tr><th>symbol</th><th>GOT slot</th><th>value</th><th>state</th><th>w</th><th /></tr></thead>
        <tbody>
          {g.entries.map((e) => (
            <tr key={e.slot} data-got={e.name}>
              <td className="b">{e.name}</td>
              <td className="mono"><Pointer addr={e.slot} kind="data">{e.slot}</Pointer></td>
              <td className="mono grow">{e.value ? <Pointer addr={e.value} kind={e.state === "resolved" ? "code" : "data"}>{e.value}</Pointer> : "—"}
                {e.target && <span className="c-muted"> {e.target}{e.lib ? ` (${e.lib})` : ""}</span>}</td>
              <td><span className={`chip st-${e.state}`}>{e.state}</span></td>
              <td>{e.writable === null ? "" : e.writable ? <span className="c-warn" title="writable: GOT overwrite possible">rw</span> : <span className="c-muted">ro</span>}</td>
              <td><button className="iconbtn" title="Add `name_got = slot` to the script" onClick={() => {
                const n = `${e.name.replace(/\W/g, "_")}_got`;
                if (g.pie && g.base) toScriptWithBase("exe_base", g.base, `${n} = exe_base + 0x${(BigInt(e.slot) - BigInt(g.base)).toString(16)}`);
                else toScript(`${n} = ${e.slot}`);
              }}>→</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface LibcInfo { path: string | null; loaded: string | null; base: string | null; choices: string[]; symbols: Record<string, string> }

function LibcTab() {
  const state = useStore(app, (s) => s.state);
  const [path, setPath] = useState<string | null>(null);
  const [info, setInfo] = useState<LibcInfo | null>(null);
  const [leak, setLeak] = useState("");
  const [sym, setSym] = useState("puts");
  const [symOff, setSymOff] = useState<string | null>(null);
  const [leakVal, setLeakVal] = useState<string | null>(null);
  const [extra, setExtra] = useState("");
  const [extraOff, setExtraOff] = useState<Record<string, string | null>>({});
  useEffect(() => {
    void bridge.call<LibcInfo>("libc.info", path ? { path } : {}).then((i) => { setInfo(i); if (!path && i.path) setPath(i.path); }, (e) => toast(e.message, "danger"));
  }, [path, state]);
  useEffect(() => {
    if (!info?.path || !sym.trim()) return setSymOff(null);
    let live = true;
    void bridge.call<{ offsets: Record<string, string | null> }>("libc.lookup", { path: info.path, names: [sym.trim()] }).then((r) => live && setSymOff(r.offsets[sym.trim()]));
    return () => { live = false; };
  }, [info?.path, sym]);
  useEffect(() => {
    // The leak can be a number or any expression (`$rax`, `*(long*)0x601018`).
    if (!leak.trim()) return setLeakVal(null);
    let live = true;
    const t = setTimeout(() => {
      // Only 0x… is parsed here; plain digits (a %ld leak) and names go to GDB, which reads them right.
      if (/^0x[0-9a-f]+$/i.test(leak.trim())) return live && setLeakVal(leak.trim().toLowerCase());
      void bridge.call<{ addr: string }>("addr.resolve", { expr: leak.trim() }).then((r) => live && setLeakVal(r.addr), () => live && setLeakVal(null));
    }, 150);
    return () => { live = false; clearTimeout(t); };
  }, [leak]);
  useEffect(() => {
    const names = extra.split(/[\s,]+/).filter(Boolean);
    if (!info?.path || !names.length) return setExtraOff({});
    void bridge.call<{ offsets: Record<string, string | null> }>("libc.lookup", { path: info.path, names }).then((r) => setExtraOff(r.offsets));
  }, [info?.path, extra]);

  if (!info) return <div className="empty">Reading libc…</div>;
  if (!info.path) return <div className="empty">No libc yet: start the program (F5), or put the challenge's libc.so.6 next to the binary.</div>;
  const base = leakVal && symOff ? "0x" + (BigInt(leakVal) - BigInt(symOff)).toString(16) : null;
  const aligned = base ? (BigInt(base) & 0xfffn) === 0n : null;
  const matches = base && info.base ? base === info.base : null;
  const useBase = base ?? info.base;
  const rows = Object.entries({ ...info.symbols, ...Object.fromEntries(Object.entries(extraOff).filter(([, v]) => v)) as Record<string, string> });
  const snippet = () => {
    const lines = [`libc_base = leak - ${symOff}  # ${sym} (${info.path!.split("/").pop()})`];
    for (const n of ["system", "/bin/sh"]) if (info.symbols[n]) lines.push(`${n === "/bin/sh" ? "binsh" : n} = libc_base + ${info.symbols[n]}`);
    return lines.join("\n");
  };
  return (
    <div data-testid="libc">
      <div className="section libc-file">
        <select value={path ?? ""} onChange={(e) => setPath(e.target.value)} aria-label="libc file">
          {info.choices.map((c) => <option key={c} value={c}>{c}{c === info.loaded ? " (loaded)" : " (bundled)"}</option>)}
        </select>
        <form onSubmit={(e) => { e.preventDefault(); const v = (new FormData(e.currentTarget).get("p") as string).trim(); if (v) setPath(v); }}>
          <input name="p" placeholder="or another libc path…" aria-label="libc path" />
        </form>
        {info.base && <span className="c-muted">base now <Pointer addr={info.base} kind="code">{info.base}</Pointer></span>}
      </div>
      <div className="calc">
        <label>leak <input value={leak} onChange={(e) => setLeak(e.target.value)} placeholder="0x7f…, 140737…, $rax, *(long*)0x601018" data-testid="libc-leak" /></label>
        <label>is <input value={sym} onChange={(e) => setSym(e.target.value)} placeholder="puts" data-testid="libc-sym" />
          <span className="c-muted mono">{symOff ? `+${symOff}` : sym ? "not in this libc" : ""}</span></label>
      </div>
      {base && (
        <div className={`calc-out ${aligned ? "" : "bad"}`} data-testid="libc-base">
          libc base = <b className="mono">{base}</b>
          {!aligned && <span className="c-warn"> · not page-aligned: wrong symbol, or a different libc</span>}
          {matches === true && <span className="c-ok"> · matches the running libc ✓</span>}
          {matches === false && aligned && <span className="c-warn"> · differs from the running libc ({info.base})</span>}
          <span className="btns">
            <button className="tbtn" onClick={() => copy(base, "base")}>copy</button>
            <button className="tbtn" onClick={() => toScript(snippet())}>→ script</button>
          </span>
        </div>
      )}
      <table className="grid vtable">
        <thead><tr><th>symbol</th><th>offset</th><th>address{useBase ? (base ? " (from leak)" : " (running)") : ""}</th><th /></tr></thead>
        <tbody>
          {rows.map(([n, off]) => {
            const abs = useBase ? hexAdd(useBase, off) : null;
            return (
              <tr key={n} data-sym={n}>
                <td className="b">{n}</td><td className="mono">{off}</td>
                <td className="mono">{abs ? <Pointer addr={abs} kind="code">{abs}</Pointer> : "—"}</td>
                <td>{abs && <button className="iconbtn" title="copy" onClick={() => copy(abs, n)}>⧉</button>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <div className="section"><input value={extra} onChange={(e) => setExtra(e.target.value)} placeholder="more symbols: mprotect dup2 …" aria-label="More libc symbols" style={{ width: "100%" }} /></div>
    </div>
  );
}

// ---------------------------------------------------------------- Gadgets window

interface Target { label: string; path: string; base: string | null; pie: boolean; kind?: "exe" | "libc" }
const QUICK = ["pop rdi", "pop rsi", "pop rdx", "pop rax", "ret", "syscall", "leave", "mov qword ptr"];

export function GadgetsView() {
  const state = useStore(app, (s) => s.state);
  const [targets, setTargets] = useState<Target[]>([]);
  const [ti, setTi] = useState(0);
  const [q, setQ] = useState("pop rdi");
  const [res, setRes] = useState<{ total: number; matches: number; gadgets: { addr: string; text: string }[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState(0);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => { void bridge.call<{ targets: Target[] }>("bin.targets").then((r) => setTargets(r.targets), () => {}); }, [state]);
  const t = targets[Math.min(ti, targets.length - 1)];
  useEffect(() => {
    if (!t) return;
    let live = true;
    setBusy(true);
    const h = setTimeout(() => {
      void bridge.call("gadgets.search", { path: t.path, query: q, limit: 300 }, 120_000).then(
        (r) => { if (live) { setRes(r); setSel(0); } }, (e) => live && toast(e.message, "danger"),
      ).finally(() => live && setBusy(false));
    }, 160);
    return () => { live = false; clearTimeout(h); };
  }, [t?.path, q]);
  useEffect(() => { list.current?.querySelector(".grow-row.sel")?.scrollIntoView({ block: "nearest" }); }, [sel]);
  const abs = (off: string) => (t?.pie ? (t.base ? hexAdd(t.base, off) : null) : off);
  const name = (text: string) => text.replace(/ ; ret$/, "").replace(/[^a-z0-9]+/gi, "_").replace(/^_|_$/g, "").slice(0, 24);
  const add = (g: { addr: string; text: string }) => {
    // Non-PIE binary: addresses are fixed. Libc / PIE: relative to a base the script defines once.
    if (!t?.pie) return toScript(`${name(g.text)} = ${g.addr}  # ${g.text}`);
    const baseName = t.kind === "exe" ? "exe_base" : "libc_base";
    toScriptWithBase(baseName, t.base, `${name(g.text)} = ${baseName} + ${g.addr}  # ${g.text}`);
  };
  const onKey = (e: React.KeyboardEvent) => {
    const n = res?.gadgets.length ?? 0;
    if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(n - 1, s + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
    else if (e.key === "Enter" && res?.gadgets[sel]) {
      e.preventDefault();
      const g = res.gadgets[sel];
      if (e.ctrlKey) add(g); else void copy(abs(g.addr) ?? g.addr, g.text);
    }
  };
  return (
    <div className="recon" data-testid="gadgets">
      <div className="gad-head">
        <select value={ti} onChange={(e) => setTi(Number(e.target.value))} aria-label="Search in">
          {targets.map((x, i) => <option key={x.path} value={i}>{x.label}{x.pie && x.base ? ` @ ${x.base}` : ""}</option>)}
        </select>
        <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={onKey} placeholder="pop rdi ; ret" aria-label="Gadget search" data-testid="gadget-query" />
        <span className="c-muted mono">{busy ? "searching…" : res ? `${res.matches} / ${res.total}` : ""}</span>
      </div>
      <div className="gad-quick">{QUICK.map((x) => <button key={x} className="chip" onClick={() => setQ(x)}>{x}</button>)}</div>
      <div className="pbody" ref={list}>
        {res?.gadgets.map((g, i) => {
          const a = abs(g.addr);
          return (
            <div key={g.addr} className={`row grow-row ${i === sel ? "sel" : ""}`} data-gadget={g.text} onMouseMove={() => setSel(i)}
              onClick={() => void copy(a ?? g.addr, g.text)} title="Click: copy address · Ctrl+Enter / →: add to the script">
              <span className="mono c-code" style={{ width: 130 }}>{a ?? `+${g.addr}`}</span>
              <span className="grow mono">{g.text}</span>
              <button className="iconbtn" title="Add to the exploit script" onClick={(e) => { e.stopPropagation(); add(g); }}>→</button>
            </div>
          );
        })}
        {res && res.gadgets.length === 0 && <div className="empty">No gadget matches. Parts are matched in order: <span className="mono">pop rdi ; ret</span></div>}
        {t?.pie && !t.base && <div className="foot c-muted">Bundled libc: addresses are offsets until you know the base (Binary → Libc).</div>}
      </div>
      <div className="wm-foot"><span className="key">↑↓</span> select <span className="key">↵</span> copy address <span className="key">Ctrl ↵</span> → script</div>
    </div>
  );
}

// ---------------------------------------------------------------- Watch window

interface WatchResult { expr: string; value: string | null; dec?: string; type?: string; chain?: string; kind?: string; error: string | null }

const watchKey = () => `itt.watch:${targetKey()}`;
function loadWatches(): string[] {
  try { return JSON.parse(localStorage.getItem(watchKey()) || "null") ?? ["$rip", "$rsp", "*(long*)$rsp"]; } catch { return ["$rip", "$rsp"]; }
}
function saveWatches(list: string[]) {
  try { localStorage.setItem(watchKey(), JSON.stringify(list)); } catch { /* private mode */ }
}

/** Add an expression to this binary's watch list (palette: `watch <expr>`). */
export function addWatch(expr: string) {
  const list = loadWatches();
  if (!list.includes(expr)) saveWatches([...list, expr]);
  window.dispatchEvent(new Event("itt-watch"));
  openWindow("watch");
}

export function WatchView() {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const target = useStore(app, (s) => s.hello?.target ?? s.hello?.file);
  const [list, setList] = useState<string[]>(loadWatches);
  const [res, setRes] = useState<WatchResult[]>([]);
  const [draft, setDraft] = useState("");
  const prev = useRef<Record<string, string | null>>({});
  const [changed, setChanged] = useState<Set<string>>(new Set());
  useEffect(() => { setList(loadWatches()); }, [target]);
  useEffect(() => {
    const on = () => setList(loadWatches());
    window.addEventListener("itt-watch", on);
    return () => window.removeEventListener("itt-watch", on);
  }, []);
  useEffect(() => {
    if (stopId < 0 || !list.length) return setRes(list.map((e) => ({ expr: e, value: null, error: stopId < 0 ? "not stopped" : null })));
    let live = true;
    void bridge.call<{ results: WatchResult[] }>("watch.eval", { exprs: list }).then((r) => {
      if (!live) return;
      const ch = new Set<string>();
      for (const x of r.results) if (x.expr in prev.current && prev.current[x.expr] !== x.value) ch.add(x.expr);
      prev.current = Object.fromEntries(r.results.map((x) => [x.expr, x.value]));
      setChanged(ch);
      setRes(r.results);
    }, () => {});
    return () => { live = false; };
  }, [stopId, list]);
  const set = (l: string[]) => { setList(l); saveWatches(l); };
  const byExpr = useMemo(() => new Map(res.map((r) => [r.expr, r])), [res]);
  return (
    <div className="recon" data-testid="watch">
      <form className="hexhead" style={{ paddingTop: 8 }} onSubmit={(e) => { e.preventDefault(); const v = draft.trim(); if (v && !list.includes(v)) set([...list, v]); setDraft(""); }}>
        <input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="add: rbp-8, *(long*)($rsp+8), counter, $rax" aria-label="Watch expression" data-testid="watch-add" />
      </form>
      <div className="pbody">
        {list.length === 0 && <div className="empty">Nothing watched. Type an expression above, or Ctrl+K → watch &lt;expr&gt;.</div>}
        {list.map((e) => {
          const r = byExpr.get(e);
          return (
            <div key={`${e}-${changed.has(e) ? stopId : 0}`} className={`row wrow ${changed.has(e) ? "flash" : ""}`} data-watch={e}>
              <span className="wexpr mono" title={r?.type}>{e}</span>
              <span className="grow mono">
                {r?.error ? <span className="c-danger">{r.error}</span>
                  : r?.chain ? <Ansi text={r.chain} />
                  : r?.value ?? <span className="c-muted">…</span>}
                {r?.dec && !r.chain && r.value !== r.dec && <span className="c-muted"> ({r.dec})</span>}
              </span>
              <button className="iconbtn" aria-label={`Stop watching ${e}`} onClick={() => set(list.filter((x) => x !== e))}>✕</button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
