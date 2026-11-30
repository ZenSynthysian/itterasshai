// Two connections, both token-protected:
// - console: launcher /pty/gdb (raw terminal bytes + JSON control frames)
// - bridge:  JSON-RPC inside GDB (state, slices, actions). Its URL arrives in the console's config frame.

import { app, applyNote } from "../state/app";
import type { Hello } from "./types";

const params = new URLSearchParams(location.search);
export const TOKEN = params.get("token") ?? "";
const LAUNCHER = params.get("launcher") ?? `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}`;

// ---------------------------------------------------------------- console

type Bytes = (data: Uint8Array) => void;

class ConsoleLink {
  private ws?: WebSocket;
  private listeners = new Set<Bytes>();
  private enc = new TextEncoder();
  private retry = 0;
  private closedForGood = false;

  connect() {
    const ws = new WebSocket(`${LAUNCHER}/pty/gdb?token=${encodeURIComponent(TOKEN)}`);
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    ws.onopen = () => {
      this.retry = 0;
      app.set({ consoleUp: true });
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") {
        const bytes = new Uint8Array(ev.data as ArrayBuffer);
        this.listeners.forEach((l) => l(bytes));
        return;
      }
      const msg = JSON.parse(ev.data);
      if (msg.type === "config" && msg.bridge) bridge.connect(`${msg.bridge}?token=${encodeURIComponent(TOKEN)}`);
      if (msg.type === "exit") {
        this.closedForGood = true;
        app.set({ exited: msg.code ?? 0 });
      }
    };
    ws.onclose = () => {
      app.set({ consoleUp: false });
      if (this.closedForGood) return;
      setTimeout(() => this.connect(), Math.min(4000, 300 * 2 ** this.retry++));
    };
  }

  onData(fn: Bytes) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  send(data: string | Uint8Array) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(typeof data === "string" ? this.enc.encode(data) : data);
  }

  resize(cols: number, rows: number) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ type: "resize", cols, rows }));
  }

  /** Type a command as if the user did: clear the current input line first (Ctrl-E, Ctrl-U). */
  type(command: string) {
    this.send(`\x05\x15${command}\r`);
  }
}

export const consoleLink = new ConsoleLink();

// ---------------------------------------------------------------- bridge

export class RpcError extends Error {
  constructor(public code: number, message: string) {
    super(message);
  }
}

type NoteHandler = (method: string, params: any) => void;

class BridgeClient {
  private ws?: WebSocket;
  private url?: string;
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; timer: number }>();
  private noteHandlers = new Set<NoteHandler>();
  private retry = 0;

  connect(url: string) {
    if (this.url === url && this.ws && this.ws.readyState <= WebSocket.OPEN) return;
    this.url = url;
    this.ws?.close();
    this.open();
  }

  private open() {
    const ws = new WebSocket(this.url!);
    this.ws = ws;
    ws.onopen = async () => {
      this.retry = 0;
      // "Up" only once the first sync is in: hello, state, breakpoints and whether pwnio is loaded.
      // F5 pressed earlier used to see io.available=false and start without pio.
      try {
        await this.resync();
      } finally {
        app.set({ bridgeUp: true });
      }
    };
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data as string);
      if (msg.id !== undefined && ("result" in msg || "error" in msg)) {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new RpcError(msg.error.code, msg.error.message));
        else p.resolve(msg.result);
        return;
      }
      const patch = applyNote(app.get(), msg);
      if (patch) app.set(patch);
      this.noteHandlers.forEach((h) => h(msg.method, msg.params));
    };
    ws.onclose = () => {
      app.set({ bridgeUp: false });
      this.pending.forEach((p) => p.reject(new RpcError(-1, "bridge disconnected")));
      this.pending.clear();
      if (ws === this.ws && app.get().exited === undefined) {
        setTimeout(() => this.open(), Math.min(4000, 300 * 2 ** this.retry++));
      }
    };
  }

  /** After (re)connecting: identity, the last known state, breakpoints, program I/O status. */
  private async resync() {
    try {
      const [hello, snap, bps, io] = await Promise.all([
        this.call<Hello>("session.hello"),
        this.call<any>("state.snapshot"),
        this.call<any[]>("bp.list").catch(() => []),
        this.call<any>("io.status").catch(() => ({ available: false, tube: null })),
      ]);
      app.set({
        hello, state: snap.state, stopId: snap.stop_id, reason: snap.reason ?? undefined,
        exitCode: snap.exit_code, slices: snap.slices, breakpoints: bps, io: { available: io.available, tube: io.tube },
      });
      this.noteHandlers.forEach((h) => h("bridge.resync", snap));
      // Things that must be in place before "up" (F5 right after connecting), e.g. saved breakpoints.
      await Promise.all([...this.resyncHooks].map((f) => f().catch((e) => console.warn("resync hook", e))));
    } catch (e) {
      console.warn("resync failed", e);
    }
  }

  private resyncHooks = new Set<() => Promise<void>>();
  /** Run (and await) `f` at every (re)connect, before the bridge counts as up. */
  onResync(f: () => Promise<void>) { this.resyncHooks.add(f); return () => this.resyncHooks.delete(f); }

  call<T = any>(method: string, params: Record<string, unknown> = {}, timeout = 10_000): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (this.ws?.readyState !== WebSocket.OPEN) return reject(new RpcError(-1, "bridge not connected"));
      const id = this.nextId++;
      const timer = window.setTimeout(() => {
        this.pending.delete(id);
        reject(new RpcError(-2, `${method}: no reply in ${timeout} ms`));
      }, timeout);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ jsonrpc: "2.0", id, method, params }));
    });
  }

  onNote(fn: NoteHandler) {
    this.noteHandlers.add(fn);
    return () => this.noteHandlers.delete(fn);
  }
}

export const bridge = new BridgeClient();

// Keep io status fresh when pio starts a new program pty.
bridge.onNote((method, p) => {
  if ((method === "io.data" || method === "io.tube") && p.tube !== app.get().io.tube) app.set({ io: { available: true, tube: p.tube } });
});
