// Remembered per binary, across sessions: breakpoints (saved as *symbol+offset, so PIE and ASLR
// don't matter). The exploit script, watch expressions, your C types, plugin parameters and the
// window layout are saved by their own modules.

import { app } from "../state/app";
import { toast } from "../state/ui";
import { bridge } from "./conn";

interface SavedBp { location: string; enabled: boolean; condition: string | null }

const key = () => `itt.bps:${app.get().hello?.target ?? app.get().hello?.file ?? "default"}`;
let ready = false; // saving starts only after this GDB had its chance to restore

function load(): SavedBp[] {
  try { return JSON.parse(localStorage.getItem(key()) || "[]"); } catch { return []; }
}

bridge.onResync(async () => {
  ready = false;
  const saved = load();
  if (saved.length) {
    const r = await bridge.call<{ restored: number; failed?: { location: string; error: string }[]; skipped?: string }>(
      "bp.restore", { breakpoints: saved });
    if (r.restored) {
      app.set({ breakpoints: await bridge.call("bp.list") });
      toast(`Restored ${r.restored} breakpoint${r.restored === 1 ? "" : "s"} from your last session`, "ok");
    }
    if (r.failed?.length) toast(`Couldn't restore: ${r.failed.map((f) => f.location).join(", ")}`, "warn");
  } else {
    await bridge.call("bp.restore", { breakpoints: [] }).catch(() => {});
  }
  ready = true;
});

let timer: number | undefined;
bridge.onNote((method) => {
  if (method !== "bp.changed" || !ready) return;
  clearTimeout(timer);
  timer = window.setTimeout(async () => {
    try {
      const list = await bridge.call<SavedBp[]>("bp.saveable");
      localStorage.setItem(key(), JSON.stringify(list));
    } catch { /* disconnected / private mode */ }
  }, 300);
});
