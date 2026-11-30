// Running the exploit script against the real target (bridge core_plugins/remote.py): a host:port,
// or the binary on its own without a debugger. Progress marks the editor's gutter like a local
// run; output, your typed input and print()s go to the Remote panel.

import { toast } from "../state/ui";
import { bridge } from "./conn";
import { xp } from "./exploit";
import { createStore } from "./store";

export type RemoteTarget = { kind: "tcp"; host: string; port: number } | { kind: "process" };
export interface RemoteChunk { kind: "out" | "in" | "print" | "info"; text: string }

export const remote = createStore<{ run: number; label: string; phase: "idle" | "running" | "open" | "closed"; chunks: RemoteChunk[] }>({
  run: 0, label: "", phase: "idle", chunks: [],
});

const push = (c: RemoteChunk) => remote.set((s) => {
  const last = s.chunks[s.chunks.length - 1];
  // Merge consecutive output so the pane isn't thousands of spans.
  if (last && last.kind === c.kind && c.kind !== "info") return { chunks: [...s.chunks.slice(0, -1), { kind: c.kind, text: last.text + c.text }] };
  return { chunks: [...s.chunks, c].slice(-400) };
});

export async function runRemote(target: RemoteTarget) {
  const code = xp.get().code;
  xp.set({ running: true, lines: {} });
  remote.set({ chunks: [], phase: "running" });
  try {
    const r = await bridge.call<{ run: number; target: string }>("remote.run", { code, target }, 20_000);
    remote.set({ run: r.run, label: r.target });
    push({ kind: "info", text: `connected: ${r.target}` });
  } catch (e) {
    xp.set({ running: false });
    remote.set({ phase: "idle" });
    toast(`Remote: ${(e as Error).message}`, "danger");
  }
}

export async function stopRemote() {
  await bridge.call("remote.stop").catch(() => {});
  remote.set({ phase: "closed" });
  xp.set({ running: false });
}

export async function typeRemote(text: string) {
  try {
    await bridge.call("remote.send", { data: text + "\n" });
  } catch (e) {
    toast((e as Error).message, "danger");
  }
}

bridge.onNote((method, p) => {
  if (!method.startsWith("remote.")) return;
  const s = remote.get();
  if (p.run !== undefined && s.run && p.run < s.run) return;
  if (method === "remote.output") push({ kind: "out", text: p.data });
  else if (method === "remote.input") push({ kind: "in", text: p.data });
  else if (method === "remote.print") push({ kind: "print", text: p.text + "\n" });
  else if (method === "remote.closed") {
    remote.set({ phase: "closed" });
    push({ kind: "info", text: p.code !== null && p.code !== undefined ? `connection closed (exit code ${p.code})` : "connection closed" });
  } else if (method === "remote.progress") {
    if (p.status === "done") {
      xp.set({ running: false });
      if (remote.get().phase !== "closed") remote.set({ phase: "open" });
      push({ kind: "info", text: p.ok ? (p.interactive ? "interactive: type below" : "script done: the connection stays open, type below") : `stopped: ${p.error ?? "error"}` });
      if (!p.ok && p.error !== "stopped") toast(`Remote: ${p.error ?? "error"}`, "danger");
      return;
    }
    xp.set((x) => ({ lines: { ...x.lines, [p.line]: { status: p.status, error: p.error, value: p.value, end: p.end } } }));
  }
});
