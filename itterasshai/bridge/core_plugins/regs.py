"""Registers slice: values, what changed since the last stop, and pwndbg's annotation."""

from itterasshai.bridge import api
from itterasshai.bridge.registry import StopContext, on_stop, rpc


@on_stop("regs", order=10, budget_ms=50)
def regs_slice(ctx: StopContext) -> dict:
    prev = {r["name"]: r["value"] for r in ctx.prev["regs"]} if ctx.prev else {}
    rows = []
    for name, value in api.regs():
        v = api.hx(value)
        rows.append({
            "name": name,
            "value": v,
            "changed": bool(prev) and prev.get(name) != v,
            "chain": api.chain_text(value) if value is not None else "",
        })
    return {"regs": rows, "changed": [r["name"] for r in rows if r["changed"]]}


@rpc("regs.get")
def regs_get(params: dict) -> list:
    """Read registers right now (fails with RUNNING / NO_PROCESS when they can't be read)."""
    return [{"name": n, "value": api.hx(v)} for n, v in api.regs()]
