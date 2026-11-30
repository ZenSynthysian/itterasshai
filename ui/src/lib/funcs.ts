// The main binary's function list (for the palette and the Functions window) and a cache of
// whole-function listings keyed by function start (code doesn't change between stops).

import { app } from "../state/app";
import { bridge } from "./conn";
import { createStore } from "./store";
import type { FuncInfo, FuncListing } from "./types";

export const funcs = createStore<{ list: FuncInfo[] | null; key: string }>({ list: null, key: "" });

let loading: Promise<void> | null = null;

/** Load (or reload, when the pid changed and PIE moved things) the function list. */
export function loadFunctions(force = false): Promise<void> {
  const s = app.get();
  const key = `${s.hello?.file ?? ""}:${s.hello?.pid ?? 0}`;
  if (!force && funcs.get().key === key && funcs.get().list) return Promise.resolve();
  if (loading) return loading;
  loading = bridge.call<{ functions: FuncInfo[] }>("func.list").then(
    (r) => { funcs.set({ list: r.functions, key }); },
    () => {},
  ).finally(() => { loading = null; });
  return loading;
}

const listings = new Map<string, Promise<FuncListing>>();
let listingKey = "";

/** The whole function containing `addr` (cached by the address asked for, per process). */
export function functionListing(addr: string, lines = 64): Promise<FuncListing> {
  const pid = app.get().hello?.pid ?? 0;
  if (`${pid}` !== listingKey) { listings.clear(); listingKey = `${pid}`; }
  const k = `${addr}:${lines}`;
  if (!listings.has(k)) {
    if (listings.size > 64) listings.clear();
    const p = bridge.call<FuncListing>("disasm.function", { addr, lines });
    p.catch(() => listings.delete(k));
    listings.set(k, p);
  }
  return listings.get(k)!;
}

export function dropListings() {
  listings.clear();
}
