// Inspect: any value as an expandable tree (struct fields with offsets, array elements, pointers
// you can follow), live at every stop. Plus your own C types for binaries without debug info.

import { useEffect, useMemo, useRef, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { defineTypes, userTypes } from "../lib/usertypes";
import { app } from "../state/app";
import { openWindow, toast } from "../state/ui";
import { Pointer } from "../components/common";

interface TNode {
  name: string; path: string; type: string; kind: "struct" | "union" | "array" | "pointer" | "scalar"; size: number;
  offset: number | null; addr: string | null; value: string; expandable?: boolean; children?: TNode[]; count?: number; more?: number; bits?: string;
}

const COMMON = ["char[64]", "unsigned char[64]", "int[16]", "unsigned int[16]", "long[16]", "unsigned long[16]", "short[16]", "double[8]", "char *[8]"];

export function inspectArg(expr: string, as?: string | null) { return JSON.stringify({ expr, as: as ?? "" }); }

/** Open an Inspect window on `expr`, optionally viewed as a type. */
export function openInspect(expr: string, as?: string | null) {
  openWindow("inspect", inspectArg(expr, as), undefined, `Inspect · ${as ? `${as} @ ` : ""}${expr}`);
}

export function InspectView({ arg }: { arg: string }) {
  const init = useMemo(() => { try { return JSON.parse(arg) as { expr: string; as: string }; } catch { return { expr: arg, as: "" }; } }, [arg]);
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const [expr, setExpr] = useState(init.expr);
  const [as, setAs] = useState(init.as);
  const [applied, setApplied] = useState(init);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [limit, setLimit] = useState(64);
  const [tree, setTree] = useState<TNode | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [showTypes, setShowTypes] = useState(false);
  const types = useStore(userTypes, (s) => s.types);
  const prev = useRef<Map<string, string>>(new Map());
  const [changed, setChanged] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (stopId < 0 || !applied.expr) return;
    let live = true;
    bridge.call<{ tree: TNode }>("inspect.eval", { expr: applied.expr, as: applied.as || null, expanded: [...expanded], limit }).then((r) => {
      if (!live) return;
      // Values that changed since the last stop flash (by path).
      const now = new Map<string, string>();
      const walk = (n: TNode) => { now.set(n.path, n.value); n.children?.forEach(walk); };
      walk(r.tree);
      const ch = new Set<string>();
      if (prev.current.size) for (const [p, v] of now) if (prev.current.has(p) && prev.current.get(p) !== v) ch.add(p);
      prev.current = now;
      setChanged(ch);
      setTree(r.tree);
      setErr(null);
    }, (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [applied, expanded, limit, stopId, types]);

  const toggle = (p: string) => setExpanded((s) => { const n = new Set(s); if (n.has(p)) n.delete(p); else n.add(p); return n; });
  const apply = () => { prev.current = new Map(); setExpanded(new Set()); setApplied({ expr: expr.trim(), as: as.trim() }); };

  const rows: { n: TNode; depth: number }[] = [];
  const flat = (n: TNode, depth: number) => { rows.push({ n, depth }); n.children?.forEach((c) => flat(c, depth + 1)); };
  if (tree) flat(tree, 0);

  return (
    <div className="inspect" data-testid="inspect">
      <form className="insp-bar" onSubmit={(e) => { e.preventDefault(); apply(); }}>
        <input value={expr} onChange={(e) => setExpr(e.target.value)} placeholder="head, *list, $rdi, 0x4052a0, *(long*)0x404060" aria-label="Expression" data-testid="inspect-expr" spellCheck={false} />
        <span className="c-muted">as</span>
        <input value={as} onChange={(e) => setAs(e.target.value)} list="insp-types" placeholder="(its own type) · struct item · int[16]" aria-label="View as type" data-testid="inspect-as" spellCheck={false} />
        <datalist id="insp-types">{[...types, ...types.map((t) => `${t}[4]`), ...COMMON].map((t) => <option key={t} value={t} />)}</datalist>
        <button className="tbtn" type="submit">Show ↵</button>
        <button type="button" className={`tbtn ${showTypes ? "on" : ""}`} onClick={() => setShowTypes(!showTypes)} data-testid="inspect-types-toggle"
          title="Define your own structs (C) for binaries without debug info">Types{types.length ? ` · ${types.length}` : ""}</button>
      </form>
      {showTypes && <TypesEditor onUse={(t) => { setAs(t); setApplied({ expr: expr.trim(), as: t }); setExpanded(new Set()); }} />}
      <div className="pbody">
        {err ? <div className="err" data-testid="inspect-error">{err}</div> : !tree ? <div className="empty">{stopId < 0 ? "Shows up when the program is stopped." : "…"}</div> : (
          <table className="grid vtable insp-table" data-testid="inspect-tree">
            <thead><tr><th>name</th><th>type</th><th title="offset inside its parent">+off</th><th>address</th><th>value</th></tr></thead>
            <tbody>
              {rows.map(({ n, depth }) => (
                <tr key={n.path} data-path={n.path} className={`k-${n.kind} ${changed.has(n.path) ? "flash" : ""}`}>
                  <td style={{ paddingLeft: 8 + depth * 16 }} className="b">
                    {n.expandable && n.path !== "" ? (
                      <button className="caret" onClick={() => toggle(n.path)} aria-label={`Expand ${n.name}`}>{n.children ? "▾" : "▸"}</button>
                    ) : <span className="caret-sp" />}
                    {n.name}{n.bits ? <span className="c-muted"> :{n.bits.split("+")[1]}</span> : null}
                  </td>
                  <td className="c-muted">{n.type}</td>
                  <td className="c-muted">{n.offset !== null ? `+0x${n.offset.toString(16)}` : ""}</td>
                  <td>{n.addr ? <Pointer addr={n.addr}>{n.addr}</Pointer> : ""}</td>
                  <td className="grow">{n.kind === "pointer" && /^0x[0-9a-f]+/.test(n.value) && n.value !== "0x0"
                    ? <><Pointer addr={n.value.split(" ")[0]}>{n.value.split(" ")[0]}</Pointer><span className="c-muted"> {n.value.split(" ").slice(1).join(" ")}</span></>
                    : n.value}
                    {n.more ? <button className="chip" style={{ marginLeft: 8 }} onClick={() => setLimit(1024)}>+{n.more} more</button> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function TypesEditor({ onUse }: { onUse: (t: string) => void }) {
  const st = useStore(userTypes, (s) => s);
  const [src, setSrc] = useState(st.source);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setSrc(st.source); }, [st.source]);
  const compile = async () => {
    setBusy(true);
    try {
      const ok = await defineTypes(src);
      toast(ok ? "Types loaded into GDB" : "The types didn't compile: see below", ok ? "ok" : "danger");
    } catch (e) { toast((e as Error).message, "danger"); }
    setBusy(false);
  };
  return (
    <div className="types-ed" data-testid="types-editor">
      <textarea value={src} onChange={(e) => setSrc(e.target.value)} spellCheck={false} aria-label="C type definitions" data-testid="types-source"
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void compile(); }
          else if (e.key === "Tab") { e.preventDefault(); const t = e.currentTarget, a = t.selectionStart; setSrc(src.slice(0, a) + "    " + src.slice(t.selectionEnd)); requestAnimationFrame(() => { t.selectionStart = t.selectionEnd = a + 4; }); }
        }} />
      <div className="types-bar">
        <button className="tbtn primary" disabled={busy} onClick={compile} data-testid="types-compile">Compile & load <kbd>Ctrl ↵</kbd></button>
        {st.types.map((t) => <button key={t} className="chip" onClick={() => onUse(t)} title={`View as ${t}`}>{t}</button>)}
      </div>
      {st.errors.length > 0 && (
        <div className="types-err" data-testid="types-errors">
          {st.errors.map((e, i) => <div key={i} className={e.severity === "error" ? "c-danger" : "c-warn"}>line {e.line}:{e.col} {e.message}</div>)}
        </div>
      )}
    </div>
  );
}
