// User plugins (bridge: core_plugins/plugins.py; API: itterasshai/plugin.py).

import { toast } from "../state/ui";
import { bridge } from "./conn";
import { createStore } from "./store";

export interface PluginParam { name: string; label: string; default: unknown; help: string }
export interface PluginView { name: string; title: string; description: string; params: PluginParam[]; plugin: string }
export interface PluginStatus {
  module: string; name: string; path: string; ok: boolean; error: string | null; traceback?: string; user: boolean;
  views: string[]; rpcs: string[]; slices: string[]; doc?: string;
}
export interface PluginsState { dirs: string[]; user_dir: string; plugins: PluginStatus[]; views: PluginView[] }

export const plugins = createStore<PluginsState>({ dirs: [], user_dir: "", plugins: [], views: [] });

export function refreshPlugins() {
  return bridge.call<PluginsState>("plugins.list").then((p) => plugins.set(p), () => {});
}

bridge.onNote((method, p) => {
  if (method === "bridge.resync") void refreshPlugins();
  else if (method === "plugins.changed") {
    plugins.set({ dirs: p.dirs, user_dir: p.user_dir, plugins: p.plugins, views: p.views });
    const names: string[] = p.changed ?? [];
    const failed = (p.plugins as PluginStatus[]).filter((x) => !x.ok && names.includes(x.name));
    if (failed.length) toast(`Plugin ${failed[0].name} failed: ${failed[0].error}`, "danger");
    else if (names.length) toast(`Reloaded ${names.join(", ")}`);
  }
});

const key = (view: string) => `itt.plugin:${view}`;
export function savedParams(v: PluginView): Record<string, string> {
  const defaults = Object.fromEntries(v.params.map((p) => [p.name, String(p.default ?? "")]));
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem(key(v.name)) || "{}") };
  } catch {
    return defaults;
  }
}
export function setParams(view: string, params: Record<string, string>) {
  try { localStorage.setItem(key(view), JSON.stringify(params)); } catch { /* private mode */ }
  return bridge.call("plugins.set_params", { view, params });
}
