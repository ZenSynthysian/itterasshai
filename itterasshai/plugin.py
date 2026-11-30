"""The plugin API: everything a plugin imports.

A plugin is one Python file in a plugin folder:

    ~/.config/itterasshai/plugins/      yours (survives reinstalls)
    <repo>/plugins/                     the examples that ship with Itterasshai
    $ITTERASSHAI_PLUGINS                more folders, ':'-separated

It is loaded when GDB starts and reloaded whenever you save it (or `itt reload`). A minimal one:

    from itterasshai.plugin import view, table, api

    @view("regs_hex", title="Registers (hex)")
    def regs_hex(ctx, params):
        return table([{"reg": n, "value": api.hx(v)} for n, v in api.regs()])

`@view` makes a window you open from Ctrl+K. Its function runs at every stop while the window
is open and returns one of:

    table(rows, columns=None)         rows: list of dicts. Hex strings become clickable addresses.
    text(s)                           pwndbg-style text; ANSI colours are kept (theme-mapped).
    graph(nodes, edges, layout=...)   boxes and arrows (linked lists, trees). See graph().
    anything JSON-able                shown as a JSON tree.

`params=[param(...)]` adds input fields at the top of the window; their values arrive as
`params` (a dict). Raising an exception shows an error card in that window only.

Also available: `rpc` (a method the UI or other code can call), `on_stop` (a raw slice),
`api` (Itterasshai's helpers over pwndbg: regs, read_mem, telescope, vmmap, symbol, resolve,
describe_addr, function_bounds, …), and `run(cmd)` (a GDB/pwndbg command, output as text).
You may import gdb and pwndbg directly too.
"""

from __future__ import annotations

from typing import Any, Callable

from itterasshai.bridge.registry import REGISTRY, StopContext, on_stop, rpc

__all__ = ["view", "param", "table", "text", "graph", "node", "suggest", "rpc", "on_stop", "api", "run", "VIEWS", "PARAMS"]

# view name -> {"title", "description", "params", "module"}
VIEWS: dict[str, dict] = {}
# view name -> current parameter values (set from the UI)
PARAMS: dict[str, dict] = {}


def param(name: str, label: str | None = None, default: Any = "", help: str = "") -> dict:  # noqa: A002
    """An input field shown at the top of the view's window."""
    return {"name": name, "label": label or name, "default": default, "help": help}


def view(name: str, *, title: str | None = None, description: str = "", params: list[dict] | None = None,
         order: int = 200, budget_ms: float = 200.0) -> Callable:
    """A window computed at every stop while it's open: fn(ctx, params) -> view data."""

    def deco(fn: Callable[[StopContext, dict], Any]):
        module = getattr(fn, "__module__", "")
        defaults = {p["name"]: p.get("default", "") for p in (params or [])}

        def handler(ctx: StopContext):
            return fn(ctx, {**defaults, **PARAMS.get(name, {})})

        handler.__module__ = module
        REGISTRY.on_stop(name, order=order, budget_ms=budget_ms, lazy=True)(handler)
        VIEWS[name] = {"name": name, "title": title or name, "description": description or (fn.__doc__ or "").strip().split("\n")[0],
                       "params": params or [], "module": module}
        return fn

    return deco


def table(rows: list[dict], columns: list[str] | None = None) -> dict:
    cols = columns or list(dict.fromkeys(k for r in rows for k in r))
    return {"kind": "table", "columns": cols, "rows": rows}


def text(s: str) -> dict:
    return {"kind": "text", "text": s}


def node(id: str, title: str, fields: list[dict] | None = None, subtitle: str = "", tone: str = "") -> dict:  # noqa: A002
    """A graph box. fields: [{"name", "value", "target"?: id of another node}]; tone: ''|'warn'|'danger'|'accent'."""
    return {"id": id, "title": title, "subtitle": subtitle, "fields": fields or [], "tone": tone}


def graph(nodes: list[dict], edges: list[dict], layout: str = "auto", note: str = "", suggest: dict | None = None) -> dict:
    """Boxes and arrows. edges: [{"from": id, "to": id, "label"?: str, "back"?: bool}].
    layout: 'chain' (left to right, wrapping), 'tree' (top-down layers), 'auto' (chain when every
    node has at most one forward edge). suggest: see suggest()."""
    out = {"kind": "graph", "nodes": nodes, "edges": edges, "layout": layout, "note": note}
    if suggest:
        out["suggest"] = suggest
    return out


def suggest(param_name: str, values: list[dict], title: str = "") -> dict:
    """Clickable chips above any view: clicking one sets that input field and applies it.
    values: [{"value": "*(long*)0x404060", "label": "0x404060 → heap 0x4052a0"}]. Attach to a
    result as result["suggest"] (graph() takes it directly)."""
    return {"param": param_name, "values": values, "title": title}


def run(cmd: str) -> str:
    """Run a GDB/pwndbg command and return its output (with pwndbg's colours)."""
    import gdb

    return gdb.execute(cmd, to_string=True)


def __getattr__(name):
    if name == "api":
        import importlib

        return importlib.import_module("itterasshai.bridge.api")
    raise AttributeError(name)
