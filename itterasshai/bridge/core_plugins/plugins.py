"""User plugins: discovery, loading, error isolation, hot reload, and the "pin a command" window.

Plugins are single .py files (see itterasshai/plugin.py for the API). Each one is imported as
module `itt_plugins.<file stem>`, so everything it registers can be dropped and re-registered on
reload (REGISTRY.unregister_module) without restarting GDB.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time
import traceback

import gdb

from itterasshai import plugin as P
from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import REGISTRY, rpc

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
USER_DIR = os.path.expanduser(os.environ.get("ITTERASSHAI_USER_PLUGINS")
                              or os.path.join(os.environ.get("XDG_CONFIG_HOME", "~/.config"), "itterasshai", "plugins"))

STATUS: dict[str, dict] = {}  # module name -> status
_MTIMES: dict[str, float] = {}
_LOCK = threading.Lock()


def plugin_dirs() -> list[str]:
    dirs = [os.path.join(REPO, "plugins"), USER_DIR]
    dirs += [d for d in os.environ.get("ITTERASSHAI_PLUGINS", "").split(":") if d]
    out = []
    for d in dirs:
        d = os.path.abspath(os.path.expanduser(d))
        if d not in out:
            out.append(d)
    return out


def discover() -> dict[str, str]:
    """module name -> file path (a user plugin overrides a shipped one with the same name)."""
    found: dict[str, str] = {}
    for d in plugin_dirs():
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if f.endswith(".py") and not f.startswith("_"):
                found[f"itt_plugins.{f[:-3]}"] = os.path.join(d, f)
    return found


def _unload(mod: str) -> None:
    REGISTRY.unregister_module(mod)
    for v in [k for k, meta in P.VIEWS.items() if meta["module"] == mod]:
        P.VIEWS.pop(v, None)
    sys.modules.pop(mod, None)


def _load(mod: str, path: str) -> dict:
    _unload(mod)
    st = {"module": mod, "name": mod.split(".", 1)[1], "path": path, "ok": True, "error": None,
          "user": not path.startswith(os.path.join(REPO, "plugins")), "loaded": time.time()}
    old_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # no __pycache__ in your plugin folder
    try:
        spec = importlib.util.spec_from_file_location(mod, path)
        m = importlib.util.module_from_spec(spec)
        sys.modules[mod] = m
        spec.loader.exec_module(m)
        st["doc"] = (m.__doc__ or "").strip().split("\n")[0]
    except Exception as e:  # noqa: BLE001 - a broken plugin must not break the bridge
        _unload(mod)  # half-registered handlers go too
        st.update(ok=False, error=f"{type(e).__name__}: {e}", traceback=traceback.format_exc(limit=8))
    finally:
        sys.dont_write_bytecode = old_dwb
    st["views"] = [v for v, meta in P.VIEWS.items() if meta["module"] == mod]
    st["rpcs"] = [n for n, r in REGISTRY.rpcs.items() if r.module == mod]
    st["slices"] = [n for n, h in REGISTRY.stop_handlers.items() if h.module == mod]
    try:
        _MTIMES[path] = os.path.getmtime(path)
    except OSError:
        pass
    STATUS[mod] = st
    return st


def load_all(only_changed: bool = False) -> list[dict]:
    """(Re)load plugins. only_changed: just files that are new, changed or gone."""
    with _LOCK:
        found = discover()
        changed = []
        for mod in [m for m in STATUS if m not in found]:  # deleted files
            _unload(mod)
            STATUS.pop(mod, None)
            changed.append({"module": mod, "removed": True})
        for mod, path in found.items():
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            if only_changed and STATUS.get(mod, {}).get("path") == path and _MTIMES.get(path) == mtime:
                continue
            changed.append(_load(mod, path))
    return changed


def public() -> dict:
    return {
        "dirs": plugin_dirs(), "user_dir": USER_DIR,
        "plugins": [{k: v for k, v in s.items() if k != "loaded"} for s in STATUS.values()],
        "views": [{k: v for k, v in meta.items() if k != "module"} | {"plugin": meta["module"].split(".", 1)[-1]} for meta in P.VIEWS.values()],
    }


def _after_reload(changed: list[dict]) -> None:
    if not changed:
        return
    events.broadcast("plugins.changed", {**public(), "changed": [c.get("name") or c["module"] for c in changed]})
    for c in changed:  # open windows of reloaded views get fresh data right away
        for v in c.get("views", []):
            events.refresh_slice(v)


# ---------------------------------------------------------------- hot reload (file watcher)

def _watch() -> None:
    while True:
        time.sleep(1.0)
        try:
            found = discover()
            stale = set(found) != set(STATUS) or any(_MTIMES.get(p) != os.path.getmtime(p) for p in found.values())
        except OSError:
            stale = True
        if stale:
            gdb.post_event(lambda: _after_reload(load_all(only_changed=True)))


def start() -> None:
    os.makedirs(USER_DIR, exist_ok=True)
    load_all()
    if os.environ.get("ITTERASSHAI_NO_PLUGIN_WATCH") is None:
        threading.Thread(target=_watch, daemon=True, name="itt-plugin-watch").start()


# ---------------------------------------------------------------- RPCs

@rpc("plugins.list")
def plugins_list(params: dict) -> dict:
    return public()


@rpc("plugins.reload")
def plugins_reload(params: dict) -> dict:
    changed = load_all(only_changed=False)
    _after_reload(changed)
    return public()


@rpc("plugins.set_params", main_thread=False)
def plugins_set_params(params: dict) -> dict:
    """{view, params}: the input fields of a view's window; recomputes it."""
    name = str(params["view"])
    if name not in P.VIEWS:
        raise BridgeError(GDB_ERROR, f"no view {name!r}")
    P.PARAMS[name] = dict(params.get("params") or {})
    gdb.post_event(lambda: events.refresh_slice(name))
    return {"ok": True}


RUN_CONTROL = {"c", "continue", "n", "next", "s", "step", "ni", "nexti", "si", "stepi", "r", "run", "start", "starti",
               "finish", "fin", "u", "until", "advance", "jump", "kill", "k", "pio", "reverse-step", "reverse-next",
               "reverse-continue", "rc", "rn", "rs", "rsi", "rni", "record", "restart", "signal", "call", "quit", "q"}


@rpc("cmd.capture")
def cmd_capture(params: dict) -> dict:
    """Run a command for a pinned-command window and return its (coloured) output."""
    cmd = str(params["command"]).strip()
    if not cmd:
        raise BridgeError(GDB_ERROR, "empty command")
    word = cmd.split()[0]
    if word in RUN_CONTROL:
        # Re-run at every stop, these would step forever.
        raise BridgeError(GDB_ERROR, f"`{word}` moves the program: a pinned window re-runs its command at every stop")
    if api.inferior_state() == "running":
        return {"output": None, "error": "the program is running"}
    t0 = time.perf_counter()
    try:
        out = gdb.execute(cmd, to_string=True)
        return {"output": out, "error": None, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except gdb.error as e:
        return {"output": None, "error": str(e)}


start()


TEMPLATE = '''"""{title}: a starter plugin. Edit and save: Itterasshai reloads it right away.

Open it with Ctrl+K → "{title}". The API is documented in itterasshai/plugin.py;
plugins/linked_list.py is a bigger example (a graph view with input fields).
"""

from itterasshai.plugin import api, param, table, view


@view("{name}", title="{title}", params=[param("count", "words", "8", "how many stack words")])
def {name}(ctx, params):
    """Stack words that point into code, with their symbols."""
    sp = api.sp()
    rows = []
    for row in api.telescope(sp, int(params["count"] or 8)):
        rows.append({{"addr": row["addr"], "value": row["value"], "kind": row["kind"], "symbol": row.get("sym") or ""}})
    return table(rows)
'''


@rpc("plugins.new", main_thread=False)
def plugins_new(params: dict) -> dict:
    """{name}: write a starter plugin into the user plugin folder (never overwrites)."""
    import re

    name = str(params.get("name", "")).strip()
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,40}", name):
        raise BridgeError(GDB_ERROR, "use a Python identifier: lowercase letters, digits, underscores")
    os.makedirs(USER_DIR, exist_ok=True)
    path = os.path.join(USER_DIR, f"{name}.py")
    if os.path.exists(path):
        raise BridgeError(GDB_ERROR, f"{path} already exists")
    title = name.replace("_", " ").capitalize()
    with open(path, "w") as f:
        f.write(TEMPLATE.format(name=name, title=title))
    gdb.post_event(lambda: _after_reload(load_all(only_changed=True)))
    return {"path": path}
