import { useEffect, useMemo, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { parseAnsi } from "../lib/ansi";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import type { AddrInfo, MemKind } from "../lib/types";
import { app } from "../state/app";
import { openWindow, showCode, ui, type PanelId } from "../state/ui";
import { Icon } from "./Icons";

export function Ansi({ text, className }: { text: string; className?: string }) {
  const spans = useMemo(() => parseAnsi(text), [text]);
  return (
    <span className={className}>
      {spans.map((s, i) => (s.cls ? <span key={i} className={s.cls}>{s.text}</span> : s.text))}
    </span>
  );
}

export function PanelHeader({ title, meta, children }: { title: string; meta?: ReactNode; children?: ReactNode }) {
  return (
    <div className="phead">
      <span className="adot" />
      <span className="title">{title}</span>
      <span className="spacer" />
      {children}
      {meta !== undefined && <span className="meta">{meta}</span>}
    </div>
  );
}

export function Panel(props: { id: PanelId; title?: string; meta?: ReactNode; grow?: boolean; children: ReactNode; tabs?: ReactNode; style?: React.CSSProperties; actions?: ReactNode }) {
  const focused = useStore(ui, (s) => s.focusedPanel === props.id);
  const zoomed = useStore(ui, (s) => s.zoom === props.id);
  return (
    <section className={`panel ${props.grow ? "grow" : ""} ${focused ? "focused" : ""} ${zoomed ? "zoomed" : ""}`}
      data-panel={props.id} style={props.style} tabIndex={-1} aria-label={props.title}
      onDoubleClick={(e) => (e.target as HTMLElement).closest(".phead, .tabs") && ui.set({ zoom: zoomed ? null : props.id })}>
      {props.tabs ?? (props.title && <PanelHeader title={props.title} meta={zoomed ? <>{props.meta} · zoomed · Alt Z / Esc</> : props.meta}>{props.actions}</PanelHeader>)}
      {props.children}
    </section>
  );
}

export function Tabs<T extends string>({ tabs, active, onChange, meta }: { tabs: [T, string][]; active: T; onChange: (t: T) => void; meta?: ReactNode }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(([id, label]) => (
        <button key={id} role="tab" aria-selected={active === id} className={`tab ${active === id ? "active" : ""}`} onClick={() => onChange(id)}>
          {label}
        </button>
      ))}
      <span className="spacer" />
      {meta && <span className="meta" style={{ color: "var(--text-muted)", fontSize: 11 }}>{meta}</span>}
    </div>
  );
}

export const kindClass = (k: MemKind | undefined) => (k ? `c-${k}` : "");

// ---------------------------------------------------------------- pointer chip + hover card

const infoCache = new Map<string, Promise<AddrInfo | null>>();
function describe(addr: string): Promise<AddrInfo | null> {
  const key = `${app.get().stopId}:${addr}`;
  if (!infoCache.has(key)) {
    if (infoCache.size > 500) infoCache.clear();
    infoCache.set(key, bridge.call<AddrInfo>("addr.resolve", { expr: addr }).catch(() => null));
  }
  return infoCache.get(key)!;
}

export function showInMemory(addr: string) {
  ui.set({ memoryExpr: addr, rightTab: "memory" });
}

/** A clickable address. Code: click shows its function in Disassembly (Esc back), Shift opens it in a
 * window. Data: click shows it in the Memory panel, Shift opens a Memory window. Alt: telescope. */
export function Pointer({ addr, children, kind }: { addr: string; children: ReactNode; kind?: MemKind }) {
  const [card, setCard] = useState<{ x: number; y: number; info: AddrInfo | null } | null>(null);
  const code = kind === "code";
  const open = (e: React.MouseEvent | React.KeyboardEvent) => {
    e.stopPropagation();
    if (e.altKey) openWindow("telescope", addr);
    else if (code && e.shiftKey) openWindow("disasm", addr);
    else if (code) showCode(addr);
    else if (e.shiftKey) openWindow("memory", addr);
    else showInMemory(addr);
  };
  return (
    <span className={`ptr ${kindClass(kind)}`} role="button" tabIndex={0} data-addr={addr}
      onClick={open} onKeyDown={(e) => e.key === "Enter" && open(e)}
      onMouseEnter={(e) => {
        const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
        setCard({ x: r.left, y: r.bottom + 6, info: null });
        void describe(addr).then((info) => setCard((c) => (c ? { ...c, info } : c)));
      }}
      onMouseLeave={() => setCard(null)}>
      {children}
      {card && createPortal(
        <div className="hovercard" style={{ left: Math.min(card.x, window.innerWidth - 420), top: card.y }}>
          {card.info ? (
            <>
              <div className={kindClass(card.info.kind)}>
                {card.info.addr} {card.info.perm ?? ""} {card.info.objfile ? `${card.info.objfile.split("/").pop()}+${card.info.offset}` : "unmapped"}
              </div>
              {card.info.sym && <div>{card.info.sym}</div>}
            </>
          ) : <div className="c-muted">{addr}</div>}
          <div className="hint">{code ? "Click: show this function in Disassembly (Esc back) · Shift-click: window · Alt-click: telescope"
            : "Click: show in Memory · Shift-click: new window · Alt-click: telescope"}</div>
        </div>,
        document.body,
      )}
    </span>
  );
}

export function useMotionOn(): boolean {
  const rapid = useStore(app, (s) => s.rapid);
  const pref = useStore(ui, (s) => s.motion);
  const [reduced, setReduced] = useState(() => matchMedia("(prefers-reduced-motion: reduce)").matches);
  useEffect(() => {
    const mq = matchMedia("(prefers-reduced-motion: reduce)");
    const on = () => setReduced(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return !rapid && (pref === "on" || (pref === "system" && !reduced));
}

export function CloseButton({ onClick, label = "Close" }: { onClick: () => void; label?: string }) {
  return <button className="iconbtn" aria-label={label} onClick={onClick}><Icon name="close" size={14} /></button>;
}
