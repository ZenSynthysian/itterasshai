// Your C type definitions (for binaries without debug info): compiled and loaded into GDB by the
// bridge (core_plugins/types.py). Saved per binary in this browser and reloaded in every session.

import { app } from "../state/app";
import { bridge } from "./conn";
import { createStore } from "./store";

export interface TypeError_ { line: number; col: number; severity: string; message: string }
export const userTypes = createStore<{ source: string; types: string[]; errors: TypeError_[]; loaded: boolean }>({
  source: "", types: [], errors: [], loaded: false,
});

const key = () => `itt.types:${app.get().hello?.target ?? app.get().hello?.file ?? "default"}`;

export const TYPES_TEMPLATE = `// Your structs, for binaries without debug info. Compiled with gcc and loaded into GDB:
// use them in Inspect ("as struct item"), casts (*(struct item *)0x4052a0) and the
// Linked list viewer ((struct item *)*(long *)0x404060). Ctrl+Enter compiles.
//
// struct item {
//     long size;
//     char *data;
//     struct item *next;
// };
`;

export async function defineTypes(source: string): Promise<boolean> {
  userTypes.set({ source });
  try { localStorage.setItem(key(), source); } catch { /* private mode */ }
  const r = await bridge.call<{ ok: boolean; types: string[]; errors: TypeError_[] }>("types.define", { source }, 30_000);
  userTypes.set({ types: r.types, errors: r.errors, loaded: r.ok });
  return r.ok;
}

function savedSource(): string {
  try { return localStorage.getItem(key()) ?? ""; } catch { return ""; }
}

// A new session (or reconnect): load the saved types into this GDB.
bridge.onNote((method) => {
  if (method !== "bridge.resync") return;
  const src = savedSource();
  userTypes.set({ source: src || TYPES_TEMPLATE });
  if (src.replace(/\/\/.*$/gm, "").trim()) void defineTypes(src).catch(() => {});
});
