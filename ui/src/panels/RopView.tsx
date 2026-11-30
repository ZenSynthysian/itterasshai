// ROP chain: the stack read as a chain (bridge core_plugins/rop.py). Each link: a gadget with the
// values its pops load, or a function called with the arguments the chain set up. Links behind
// rsp are done, the one pc is in is "now", the next one is marked.

import { useStore } from "../lib/store";
import type { RopLink, RopSlice, RopValue } from "../lib/types";
import { app, sliceAt } from "../state/app";
import { Pointer } from "../components/common";

function Val({ v }: { v: RopValue }) {
  if (!v.value) return <span className="c-muted">?</span>;
  return (
    <span>
      <Pointer addr={v.value}>{v.value}</Pointer>
      {v.sym ? <span className="c-muted"> &lt;{v.sym}&gt;</span> : null}
      {v.str ? <span className="c-string"> "{v.str}"</span> : null}
    </span>
  );
}

export function RopView() {
  const rop = useStore(app, (s) => sliceAt(s, "rop")) as RopSlice | null | undefined;
  const state = useStore(app, (s) => s.state);
  if (!rop) {
    return <div className="empty" data-testid="rop-empty">{state === "stopped"
      ? "No chain on the stack here. It shows up when a ret is about to pop a gadget (right after your overflow), and stays while you step through it."
      : "Shows up when the program is stopped."}</div>;
  }
  return (
    <div className="rop" data-testid="rop">
      <div className="rop-head c-muted">chain from <Pointer addr={rop.start}>{rop.start}</Pointer> · {rop.links.length} links · rsp {rop.rsp}</div>
      <ol className="rop-list">
        {rop.links.map((l, i) => <Link key={l.slot} l={l} i={i} />)}
      </ol>
    </div>
  );
}

function Link({ l, i }: { l: RopLink; i: number }) {
  return (
    <li className={`rop-link k-${l.kind} st-${l.state}`} data-state={l.state} data-slot={l.slot}>
      <span className="rop-n">{i + 1}</span>
      <span className="rop-slot mono c-muted">{l.slot}</span>
      <div className="rop-body">
        {l.kind === "function" ? (
          <div className="mono"><b className="c-code">{l.name}</b>(
            {(l.args ?? []).filter((a, k, all) => a.value || all.slice(k + 1).some((x) => x.value)).map((a, k) => (
              <span key={a.reg}>{k > 0 ? ", " : ""}<span className="c-muted">{a.reg}=</span><Val v={a} /></span>
            ))})</div>
        ) : (
          <div className="mono"><Pointer addr={l.value}>{l.value}</Pointer> <span className="rop-text">{l.text}</span>
            {l.kind === "ret" && <span className="c-muted"> (stack alignment)</span>}</div>
        )}
        {l.sets?.map((s) => (
          <div key={s.slot} className="rop-set mono"><span className="c-muted">{s.slot}</span> {s.reg} ← <Val v={s} /></div>
        ))}
      </div>
      <span className="rop-state">{l.state === "now" ? "◀ pc" : l.state === "next" ? "next" : l.state === "done" ? "✓" : ""}</span>
    </li>
  );
}

/** For the Stack panel: what each chain slot is (by slot address). */
export function ropLabels(rop: RopSlice | null | undefined): Map<string, string> {
  const m = new Map<string, string>();
  if (!rop) return m;
  for (const l of rop.links) {
    m.set(l.slot, l.kind === "function" ? `⛓ call ${l.name}` : l.kind === "ret" ? "⛓ ret (align)" : `⛓ ${l.text}`);
    for (const s of l.sets ?? []) m.set(s.slot, `⛓ ${s.reg} ←`);
  }
  return m;
}
