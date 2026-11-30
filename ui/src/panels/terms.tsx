import { FitAddon } from "@xterm/addon-fit";
import { Terminal, type ITheme } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { useEffect, useRef } from "react";
import { bridge, consoleLink } from "../lib/conn";
import { xtermShouldHandle } from "../lib/keys";
import { useStore } from "../lib/store";
import { app } from "../state/app";
import { ui } from "../state/ui";

/** xterm palette from the theme tokens, so pwndbg's ANSI colors follow the theme. */
function themeFromCss(): ITheme {
  const v = (n: string) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  return {
    background: v("--bg-panel"), foreground: v("--text-primary"), cursor: v("--accent-vivid"), cursorAccent: v("--bg-panel"),
    selectionBackground: v("--accent-soft"),
    black: v("--text-muted"), red: v("--mem-code"), green: v("--mem-string"), yellow: v("--mem-stack"),
    blue: v("--mem-heap"), magenta: v("--mem-data"), cyan: v("--accent-text"), white: v("--text-primary"),
    brightBlack: v("--text-muted"), brightRed: v("--mem-code"), brightGreen: v("--mem-string"), brightYellow: v("--mem-stack"),
    brightBlue: v("--mem-heap"), brightMagenta: v("--mem-data"), brightCyan: v("--accent-text"), brightWhite: v("--text-primary"),
  };
}

function useTerminal(opts: { convertEol?: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const theme = useStore(ui, (s) => s.theme);
  useEffect(() => {
    const t = new Terminal({
      fontFamily: '"JetBrains Mono", monospace', fontSize: 12, lineHeight: 1.25, cursorBlink: true,
      scrollback: 10000, convertEol: opts.convertEol ?? false, theme: themeFromCss(), allowTransparency: true,
    });
    const f = new FitAddon();
    t.loadAddon(f);
    t.attachCustomKeyEventHandler(xtermShouldHandle);
    t.open(host.current!);
    term.current = t;
    fit.current = f;
    const ro = new ResizeObserver(() => {
      if (host.current && host.current.offsetWidth > 0 && host.current.offsetHeight > 0) f.fit();
    });
    ro.observe(host.current!);
    return () => { ro.disconnect(); t.dispose(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    requestAnimationFrame(() => term.current && (term.current.options.theme = themeFromCss()));
  }, [theme]);
  return { host, term, fit };
}

export function ConsolePane({ hidden }: { hidden: boolean }) {
  const { host, term } = useTerminal({});
  useEffect(() => {
    const t = term.current!;
    const off = consoleLink.onData((b) => t.write(b));
    const d1 = t.onData((s) => consoleLink.send(s));
    const d2 = t.onBinary((s) => consoleLink.send(Uint8Array.from(s, (c) => c.charCodeAt(0))));
    const d3 = t.onResize(({ cols, rows }) => consoleLink.resize(cols, rows));
    consoleLink.connect();
    // Focus the console on load, unless something else already has focus (e.g. a palette opened
    // with Ctrl+K before this fires).
    setTimeout(() => { if (!document.activeElement || document.activeElement === document.body) t.focus(); }, 50);
    return () => { off(); d1.dispose(); d2.dispose(); d3.dispose(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return <div className="term" data-console ref={host} style={{ display: hidden ? "none" : undefined }} data-testid="console" />;
}

const dec = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

export function ProgramIOPane({ hidden }: { hidden: boolean }) {
  const { host, term } = useTerminal({ convertEol: true });
  const io = useStore(app, (s) => s.io);
  const bridgeUp = useStore(app, (s) => s.bridgeUp);
  useEffect(() => {
    const t = term.current!;
    let lastSeq = 0;
    const show = (chunk: { seq: number; dir: string; b64: string }) => {
      if (chunk.seq <= lastSeq) return;
      lastSeq = chunk.seq;
      if (chunk.dir === "in") {
        t.write("\x1b[2m\x1b[36m");
        t.write(dec(chunk.b64));
        t.write("\x1b[0m");
      } else t.write(dec(chunk.b64));
    };
    const catchUp = () => bridge.call<any[]>("io.history", { since: lastSeq }).then((h) => h.forEach(show), () => {});
    const off = bridge.onNote((m, p) => {
      if (m === "io.data") show(p);
      if (m === "bridge.resync") void catchUp();
    });
    const d = t.onData((s) => {
      // pwnio's pty is raw (no CR→LF), so Enter must send "\n" like pwntools' sendline.
      bridge.call("io.write", { b64: b64(s.replace(/\r/g, "\n")) }).catch((e) => t.write(`\r\n\x1b[31m[${e.message}]\x1b[0m\r\n`));
    });
    void catchUp();
    return () => { off(); d.dispose(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div style={{ display: hidden ? "none" : "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="term" ref={host} data-testid="program-io" />
      <div className="iohint">
        {!bridgeUp ? <span>connecting…</span> : !io.available ? <span className="c-warn">pwnio is not loaded: start programs with pwndbg's own terminal</span> :
          io.tube === null ? <span>No program pty yet. Start with F5 (runs <code>pio run -b</code>).</span> :
            <span>shared pty with pwnio · typing here sends to the program · <span className="c-accent">dim cyan = sent</span> · console copy: <code>set pio-show-output off</code></span>}
      </div>
    </div>
  );
}
