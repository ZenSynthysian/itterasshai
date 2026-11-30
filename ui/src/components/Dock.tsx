import { motion } from "motion/react";
import type { ReactNode } from "react";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { ui, type PanelId, type UiState } from "../state/ui";
import { spring } from "../theme/motion";
import { BacktracePanel, DisasmPanel, RegistersPanel, StackPanel } from "../panels/core";
import { HeapView, MemoryTab, VmmapView } from "../panels/data";
import { ConsolePane, ProgramIOPane } from "../panels/terms";
import { Panel, Tabs } from "./common";

type SizeKey = keyof UiState["sizes"];

function Gutter({ dir, k, sign = 1, min = 120, max = 900 }: { dir: "v" | "h"; k: SizeKey; sign?: 1 | -1; min?: number; max?: number }) {
  return (
    <div className={`gutter-${dir}`} role="separator" aria-orientation={dir === "v" ? "vertical" : "horizontal"}
      onPointerDown={(e) => {
        e.preventDefault();
        const start = dir === "v" ? e.clientX : e.clientY;
        const base = ui.get().sizes[k];
        const move = (ev: PointerEvent) => {
          const d = ((dir === "v" ? ev.clientX : ev.clientY) - start) * sign;
          ui.set((s) => ({ sizes: { ...s.sizes, [k]: Math.max(min, Math.min(max, base + d)) } }));
        };
        const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); };
        window.addEventListener("pointermove", move);
        window.addEventListener("pointerup", up);
      }} />
  );
}

/** A dock slot. When its panel is zoomed it animates out to cover the whole dock; others fade. */
function Slot({ id, children, grow, height }: { id: PanelId; children: ReactNode; grow?: boolean; height?: number }) {
  const zoom = useStore(ui, (s) => s.zoom);
  const zoomed = zoom === id;
  const hidden = zoom !== null && !zoomed;
  return (
    <motion.div layout transition={spring.window} data-slot={id}
      style={zoomed
        ? { position: "absolute", inset: "0 8px 4px", zIndex: 5, display: "flex", flexDirection: "column" }
        : { display: "flex", flexDirection: "column", minHeight: 0, flex: grow ? 1 : "none", height: grow ? undefined : height }}
      animate={{ opacity: hidden ? 0 : 1 }}
      className={hidden ? "slot-hidden" : ""}>
      <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, pointerEvents: hidden ? "none" : undefined }}>{children}</div>
    </motion.div>
  );
}

function ConsoleTabs() {
  const tab = useStore(ui, (s) => s.centerTab);
  return (
    <Panel id="console" grow tabs={<Tabs tabs={[["console", "Console"], ["io", "Program I/O"]]} active={tab} onChange={(t) => ui.set({ centerTab: t })} meta="shared pty · pwnio" />}>
      <ConsolePane hidden={tab !== "console"} />
      <ProgramIOPane hidden={tab !== "io"} />
    </Panel>
  );
}

function MemoryTabs() {
  const tab = useStore(ui, (s) => s.rightTab);
  const expr = useStore(ui, (s) => s.memoryExpr);
  return (
    <Panel id="memory" grow tabs={<Tabs tabs={[["memory", "Memory"], ["heap", "Heap"], ["vmmap", "Vmmap"]]} active={tab} onChange={(t) => ui.set({ rightTab: t })}
      meta={tab === "memory" ? `${expr ?? "rsp"} · qword rows` : undefined} />}>
      <div className="pbody" style={{ paddingTop: 8 }}>
        {tab === "memory" && <MemoryTab />}
        {tab === "heap" && <HeapView />}
        {tab === "vmmap" && <VmmapView />}
      </div>
    </Panel>
  );
}

export function Dock() {
  const sizes = useStore(ui, (s) => s.sizes);
  // D1 "Running" state: panels keep the last stop's data but dim until the next stop.
  const stale = useStore(app, (s) => s.state !== "stopped" && s.stopId > 0);
  const past = useStore(app, (s) => s.historyAt !== null);
  return (
    <main className={`dock ${stale ? "stale" : ""} ${past ? "past" : ""}`} data-testid="dock" style={{ gridTemplateColumns: `${sizes.left}px 8px minmax(320px, 1fr) 8px ${sizes.right}px` }}>
      <div className="col">
        <Slot id="regs" grow><RegistersPanel /></Slot>
        <Gutter dir="h" k="bottomLeft" sign={-1} min={90} max={600} />
        <Slot id="backtrace" height={sizes.bottomLeft}><BacktracePanel /></Slot>
      </div>
      <Gutter dir="v" k="left" min={240} max={640} />
      <div className="col">
        <Slot id="disasm" grow><DisasmPanel /></Slot>
        <Gutter dir="h" k="bottomCenter" sign={-1} min={120} max={700} />
        <Slot id="console" height={sizes.bottomCenter}><ConsoleTabs /></Slot>
      </div>
      <Gutter dir="v" k="right" sign={-1} min={300} max={800} />
      <div className="col">
        <Slot id="stack" grow><StackPanel /></Slot>
        <Gutter dir="h" k="bottomRight" sign={-1} min={120} max={700} />
        <Slot id="memory" height={sizes.bottomRight}><MemoryTabs /></Slot>
      </div>
    </main>
  );
}
