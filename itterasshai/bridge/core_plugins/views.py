"""Disassembly, stack (telescope), backtrace and vmmap slices + their on-demand RPCs."""

from itterasshai.bridge import api
from itterasshai.bridge.registry import StopContext, on_stop, rpc

STACK_SLOTS = 24


EDGE = 3
WINDOW = {"before": 6, "after": 12}  # near-pc window; the UI can change it (disasm.configure)


@on_stop("disasm", order=20, budget_ms=60)
def disasm_slice(ctx: StopContext) -> dict:
    d = _near(ctx)
    pc = int(api.pc())
    # Function bounds let the UI show (and cache) the whole function around this window.
    d["func"] = api.function_bounds(pc)
    return d


def _near(ctx: StopContext) -> dict:
    """Keep the previous window while pc stays inside it (EDGE rows from the bottom);
    otherwise recenter. The UI animates the marker in the first case and scrolls in the second."""
    BEFORE, AFTER = WINDOW["before"], WINDOW["after"]
    pc = int(api.pc())
    prev = ctx.prev
    if prev and prev.get("insns") and prev.get("window") == [BEFORE, AFTER]:
        addrs = [int(i["addr"], 16) for i in prev["insns"]]
        if pc in addrs and addrs.index(pc) < len(addrs) - EDGE:
            d = api.disasm(before=BEFORE, after=AFTER, anchor=addrs[0])
            if d["current"] is not None:
                d["anchored"] = True
                d["window"] = [BEFORE, AFTER]
                return d
    d = api.disasm(before=BEFORE, after=AFTER)
    d["anchored"] = False
    d["window"] = [BEFORE, AFTER]
    return d


@rpc("disasm.configure")
def disasm_configure(params: dict) -> dict:
    """{before, after}: rows around pc in the near view (the UI's "lines" setting)."""
    from itterasshai.bridge import events

    WINDOW["before"] = max(0, min(int(params.get("before", WINDOW["before"])), 200))
    WINDOW["after"] = max(1, min(int(params.get("after", WINDOW["after"])), 400))
    events.refresh_slice("disasm")
    return dict(WINDOW)


@rpc("disasm.function")
def disasm_function(params: dict) -> dict:
    """The whole function containing {addr: expr} (default pc): {func, insns, truncated}.
    Stripped code with no known bounds: func is null and insns is a linear run from addr."""
    api.require_stopped()
    addr = api.resolve(params["addr"]) if params.get("addr") else int(api.pc())
    b = api.function_bounds(addr)
    cap = max(16, min(int(params.get("cap", 4000)), 8000))
    if b is None:
        n = max(16, min(int(params.get("lines", 64)), 2000))
        insns = api.function_listing(addr, addr + 16 * n, n)
        return {"func": None, "addr": api.hx(addr), "insns": insns, "truncated": False}
    start, end = int(b["start"], 16), int(b["end"], 16)
    insns = api.function_listing(start, end, cap)
    last = int(insns[-1]["addr"], 16) + insns[-1]["size"] if insns else start
    return {"func": b, "addr": api.hx(addr), "insns": insns, "truncated": last < end}


@rpc("cfg.function")
def cfg_function(params: dict) -> dict:
    """The control-flow graph of the function containing {addr} (default pc)."""
    api.require_stopped()
    addr = api.resolve(params["addr"]) if params.get("addr") else int(api.pc())
    b = api.function_bounds(addr)
    start = int(b["start"], 16) if b else addr
    return api.control_flow_graph(start, max(50, min(int(params.get("limit", 2000)), 6000)))


@rpc("func.list")
def func_list(params: dict) -> dict:
    """The main binary's functions and PLT stubs (works before `run`)."""
    return {"functions": api.functions(), "base": api.hx(api.load_base())}


@rpc("disasm.get")
def disasm_get(params: dict) -> dict:
    """More context (zoomed panel) or another location: {addr?: expr, before?, after?}."""
    addr = api.resolve(params["addr"]) if params.get("addr") else None
    before = max(0, min(int(params.get("before", 6)), 200))
    after = max(1, min(int(params.get("after", 12)), 400))
    return api.disasm(addr, before, after)


@on_stop("stack", order=30, budget_ms=60)
def stack_slice(ctx: StopContext) -> dict:
    sp = api.sp()
    rows = api.telescope(sp, STACK_SLOTS)
    prev = {r["addr"]: r["value"] for r in ctx.prev["rows"]} if ctx.prev else {}
    for r in rows:
        r["changed"] = bool(prev) and r["addr"] in prev and prev[r["addr"]] != r["value"]
    return {"sp": api.hx(sp), "rows": rows}


@rpc("telescope")
def telescope_rpc(params: dict) -> dict:
    addr = api.resolve(str(params["addr"]))
    count = max(1, min(int(params.get("count", 16)), 512))
    return {"addr": api.hx(addr), "rows": api.telescope(addr, count)}


@on_stop("backtrace", order=40, budget_ms=40)
def backtrace_slice(ctx: StopContext) -> dict:
    return {"frames": api.backtrace(32)}


@on_stop("vmmap", order=50, budget_ms=40)
def vmmap_slice(ctx: StopContext) -> dict:
    return {"pages": api.vmmap()}
