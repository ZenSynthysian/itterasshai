// Decompiler (bridge core_plugins/decomp.py, radare2 + r2ghidra): pseudo-C of the function at pc,
// the line pc is in highlighted; or a function you pin. Click a line's address: Disassembly.

import React, { useEffect, useMemo, useRef, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { focusCode } from "../state/ui";

interface Line { addr: string | null; text: string }
interface Result { func: string; start: string; file: string; engine: string; lines: Line[]; current: number | null; at: string }

const KW = /\b(if|else|while|for|do|return|goto|break|continue|switch|case|default|void|int|char|long|short|unsigned|signed|uint\w*|int\w*|code|bool|float|double|struct|const|undefined\d*)\b/;
const TOKEN = /("(?:[^"\\]|\\.)*"|\/\/.*$|0x[0-9a-fA-F]+|\b\d+\b|\b[A-Za-z_]\w*(?=\()|\b[A-Za-z_]\w*\b)/g;

function Code({ text }: { text: string }) {
  const parts: React.ReactElement[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  TOKEN.lastIndex = 0;
  let k = 0;
  while ((m = TOKEN.exec(text))) {
    if (m.index > last) parts.push(<span key={k++}>{text.slice(last, m.index)}</span>);
    const t = m[0];
    const cls = t.startsWith('"') ? "tk-str" : t.startsWith("//") ? "tk-cmt" : /^(0x|\d)/.test(t) ? "tk-num"
      : KW.test(t) && t.match(KW)![0] === t ? "tk-kw" : text[m.index + t.length] === "(" ? "tk-fn" : "";
    parts.push(<span key={k++} className={cls}>{t}</span>);
    last = m.index + t.length;
  }
  if (last < text.length) parts.push(<span key={k++}>{text.slice(last)}</span>);
  return <>{parts}</>;
}

export function DecompView({ arg }: { arg?: string }) {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const [pin, setPin] = useState(arg ?? "");
  const [input, setInput] = useState(arg ?? "");
  const [r, setR] = useState<Result | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const cur = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (stopId < 0 && !pin) return;
    let live = true;
    setBusy(true);
    void bridge.call<Result>("decomp.function", pin ? { func: pin } : {}, 120_000).then(
      (x) => { if (live) { setR(x); setErr(null); setBusy(false); } },
      (e) => { if (live) { setErr(e.message); setBusy(false); } });
    return () => { live = false; };
  }, [stopId, pin]);
  useEffect(() => { cur.current?.scrollIntoView({ block: "center" }); }, [r?.current, r?.func]);
  // An address only where it first appears (r2ghidra gives the function's start to its warnings
  // and signature too), and none on comment lines.
  const lines = useMemo(() => {
    let prev: string | null = null;
    return (r?.lines ?? []).map((l) => {
      const shown = l.addr && l.addr !== prev && !l.text.trimStart().startsWith("//") ? l.addr : null;
      if (l.addr) prev = l.addr;
      return { ...l, shown };
    });
  }, [r]);
  // The address column fits the longest address (libc's are 12 hex digits).
  const gutter = useMemo(() => Math.max(4, ...lines.map((l) => (l.shown ? l.shown.replace(/^0x0*/, "").length : 0))), [lines]);
  return (
    <div className="decomp" data-testid="decomp">
      <form className="decomp-bar" onSubmit={(e) => { e.preventDefault(); setPin(input.trim()); }}>
        <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="function (empty: follow pc)" aria-label="Function" spellCheck={false} data-testid="decomp-func" />
        <button className="tbtn" type="submit">Show</button>
        {pin && <button className="tbtn" type="button" onClick={() => { setPin(""); setInput(""); }}>follow pc</button>}
        <span className="c-muted">{r ? `${r.func} · ${r.file.split("/").pop()} · ${r.engine}` : ""}{busy ? " · decompiling…" : ""}</span>
      </form>
      {err ? <div className="err" data-testid="decomp-error">{err}</div> : !r ? <div className="empty">{stopId < 0 ? "Shows the function at pc when the program is stopped." : "Decompiling…"}</div> : (
        <div className="decomp-code mono" data-testid="decomp-code">
          {lines.map((l, i) => (
            <div key={i} ref={i === r.current ? cur : undefined} className={`dl ${i === r.current ? "cur" : ""}`} data-current={i === r.current || undefined}>
              <span className="dl-addr" style={{ width: `calc(${gutter}ch + 14px)` }}>{l.shown ? <button className="linkbtn" onClick={() => focusCode(l.shown!)}>{l.shown.replace(/^0x0*/, "")}</button> : ""}</span>
              <span className="dl-text"><Code text={l.text} /></span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
