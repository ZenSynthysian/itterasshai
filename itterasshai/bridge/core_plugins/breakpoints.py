"""Breakpoints: list/add/remove/toggle, and a bp.changed notification on any change
(including breakpoints typed in the console)."""

import contextlib
import re

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc


def _notify(bp=None, *_):
    if bp is not None and not getattr(bp, "visible", True):
        return  # internal breakpoints (the payload checker's) aren't yours: no list, no push
    events.broadcast("bp.changed", {"breakpoints": api.breakpoints()})


def _notify_deleted(bp):
    if not getattr(bp, "visible", True):
        return
    events.broadcast("bp.changed", {"breakpoints": api.breakpoints(exclude=bp.number)})


gdb.events.breakpoint_created.connect(_notify)
gdb.events.breakpoint_modified.connect(_notify)
gdb.events.breakpoint_deleted.connect(_notify_deleted)


def _find(number: int) -> gdb.Breakpoint:
    for b in gdb.breakpoints():
        if b.number == number:
            return b
    raise BridgeError(GDB_ERROR, f"no breakpoint {number}")


@rpc("bp.list")
def bp_list(params: dict) -> list:
    return api.breakpoints()


@rpc("bp.add")
def bp_add(params: dict) -> dict:
    """{location: 'main' | '*0x401196' | 'vuln.c:7', condition?: str, temporary?: bool}"""
    loc = str(params["location"]).strip()
    if loc.startswith("*") and not params.get("force"):
        _check_boundary(loc[1:])
    try:
        b = gdb.Breakpoint(str(params["location"]), temporary=bool(params.get("temporary", False)))
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, str(e)) from None
    if params.get("condition"):
        b.condition = str(params["condition"])
    return {"number": b.number}


def _check_boundary(expr: str) -> None:
    """A breakpoint inside an instruction corrupts it (the program dies with SIGILL): refuse."""
    try:
        addr = api.resolve(expr)
        b = api.function_bounds(addr)
        listing = api.function_listing(int(b["start"], 16), int(b["end"], 16)) if b else []
    except Exception:  # noqa: BLE001 - can't tell (no process, odd expression): let GDB decide
        return
    for i in listing:
        a = int(i["addr"], 16)
        if a == addr:
            return
        if a < addr < a + i["size"]:
            raise BridgeError(GDB_ERROR, f"{hex(addr)} is inside the instruction at {i['addr']} ({i['sym']}): "
                              f"a breakpoint there corrupts it. Use *{i['addr']}.")


@rpc("bp.remove")
def bp_remove(params: dict) -> dict:
    _find(int(params["number"])).delete()
    return {"ok": True}


@rpc("bp.toggle")
def bp_toggle(params: dict) -> dict:
    b = _find(int(params["number"]))
    b.enabled = not b.enabled
    return {"number": b.number, "enabled": b.enabled}


@rpc("bp.toggle_at")
def bp_toggle_at(params: dict) -> dict:
    """Disassembly gutter click: remove the breakpoint at this address, or add one."""
    addr = api.resolve(str(params["addr"]))
    for b in api.breakpoints():
        if api.hx(addr) in b["addrs"]:
            _find(b["number"]).delete()
            return {"removed": b["number"]}
    b = gdb.Breakpoint(f"*{addr:#x}")
    return {"added": b.number}


# ---------------------------------------------------------------- remembered per binary

_RESTORED = {"done": False}


def _stable(loc: str) -> str:
    """`*0x401196` → `*vuln+20`: survives PIE / ASLR / a rebuilt libc; names stay as typed."""
    m = re.fullmatch(r"\*\s*(0x[0-9a-fA-F]+)", loc.strip())
    if not m:
        return loc
    sym = api.symbol(int(m.group(1), 16))
    if sym and re.fullmatch(r"[\w.@]+(\+\d+)?", sym):
        return f"*{sym}"
    return loc


@rpc("bp.saveable")
def bp_saveable(params: dict) -> list:
    """The user's breakpoints in a form that can be re-created in a new session."""
    out = []
    for b in gdb.breakpoints():
        if b.type != gdb.BP_BREAKPOINT or b.temporary or not b.visible or not b.location:
            continue
        out.append({"location": _stable(b.location), "enabled": b.enabled, "condition": b.condition})
    return out


@rpc("bp.restore")
def bp_restore(params: dict) -> dict:
    """{breakpoints: [{location, enabled, condition}]}: re-create a saved set, once per GDB
    (a reconnect to the same GDB doesn't bring back ones you deleted)."""
    if _RESTORED["done"]:
        return {"restored": 0, "skipped": "already restored in this GDB"}
    _RESTORED["done"] = True
    if any(b.visible and b.type == gdb.BP_BREAKPOINT for b in gdb.breakpoints()):
        return {"restored": 0, "skipped": "GDB already has breakpoints"}
    n, failed = 0, []
    for s in params.get("breakpoints") or []:
        try:
            with _quiet_pending():
                b = gdb.Breakpoint(str(s["location"]))
            if s.get("condition"):
                b.condition = str(s["condition"])
            if s.get("enabled") is False:
                b.enabled = False
            n += 1
        except (gdb.error, KeyError) as e:
            failed.append({"location": s.get("location"), "error": str(e).splitlines()[0]})
    return {"restored": n, "failed": failed}


@contextlib.contextmanager
def _quiet_pending():
    """Locations in a library that isn't loaded yet become pending breakpoints, without a prompt."""
    old = gdb.parameter("breakpoint pending")
    gdb.execute("set breakpoint pending on", to_string=True)
    try:
        yield
    finally:
        gdb.execute(f"set breakpoint pending {'auto' if old is None else 'on' if old else 'off'}", to_string=True)
