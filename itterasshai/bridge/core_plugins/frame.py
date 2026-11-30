"""Variables: the selected frame's locals/args with their stack ranges, and the binary's globals.

Lazy: computed on each stop only while a Variables window is open (slices.want "frame").
"""

from itterasshai.bridge import api, events
from itterasshai.bridge.registry import StopContext, on_stop, rpc

# What the Variables window shows: a frame of the backtrace ({"level": n}) or any function
# ({"func": "vuln"}: live if it's on the stack, its static layout otherwise).
TARGET: dict = {"level": 0}


def _view() -> dict:
    if TARGET.get("func"):
        return api.static_layout(str(TARGET["func"]))
    try:
        return api.frame_view(int(TARGET.get("level") or 0))
    except Exception:  # noqa: BLE001 - that frame is gone (returned): back to the current one
        TARGET.clear()
        TARGET["level"] = 0
        return api.frame_view(0)


@on_stop("frame", order=60, budget_ms=150, lazy=True)
def frame_slice(ctx: StopContext) -> dict:
    view = _view()
    prev = {v["name"]: (v.get("value"), (v.get("preview") or {}).get("hex")) for v in (ctx.prev or {}).get("vars", [])}
    same_fn = ctx.prev and ctx.prev.get("function") == view["function"]
    for v in view["vars"]:
        now = (v.get("value"), (v.get("preview") or {}).get("hex"))
        v["changed"] = bool(same_fn) and v["name"] in prev and prev[v["name"]] != now
    view["globals"] = api.globals_view()
    return view


@rpc("frame.get")
def frame_get(params: dict) -> dict:
    """{level?} or {func?}: compute without changing the window's target."""
    if params.get("func"):
        return {**api.static_layout(str(params["func"])), "globals": api.globals_view()}
    return {**api.frame_view(int(params.get("level") or 0)), "globals": api.globals_view()}


@rpc("frame.target")
def frame_target(params: dict) -> dict:
    """What the Variables window follows: {level: n} (a frame), {func: expr} (any function), {} (pc)."""
    TARGET.clear()
    if params.get("func"):
        api.resolve(str(params["func"]))  # fail now if it doesn't exist
        TARGET["func"] = str(params["func"])
    else:
        TARGET["level"] = int(params.get("level") or 0)
    events.refresh_slice("frame")
    return dict(TARGET)


@rpc("globals.get")
def globals_get(params: dict) -> dict:
    return api.globals_view()
