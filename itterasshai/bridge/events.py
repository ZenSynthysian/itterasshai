"""GDB events → session state → notifications to the UI.

On a stop we do not compute slices inside the stop handler itself: we post the
fan-out with gdb.post_event so it runs after every other stop handler,
including pwndbg's own cache resets, and so it never delays GDB's stop
processing.
"""

from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field
from typing import Callable

import gdb

from . import api
from .registry import REGISTRY, StopContext

Broadcast = Callable[[str, dict], None]


@dataclass
class Session:
    stop_id: int = 0
    state: str = "none"
    reason: dict | None = None
    exit_code: int | None = None
    slices: dict = field(default_factory=dict)  # slice name -> last data
    timings: dict = field(default_factory=dict)  # slice name -> last ms
    wanted: dict = field(default_factory=dict)  # lazy slice name -> set of client ids wanting it

    def snapshot(self) -> dict:
        return {
            "stop_id": self.stop_id,
            "state": self.state,
            "reason": self.reason,
            "exit_code": self.exit_code,
            "slices": dict(self.slices),
        }


SESSION = Session()
_broadcast: Broadcast = lambda method, params: None  # noqa: E731 - replaced by install()


def broadcast(method: str, params: dict) -> None:
    """Send a notification to every connected UI. Safe from any thread (it only enqueues)."""
    _broadcast(method, params)


def _describe(event) -> dict:
    if isinstance(event, gdb.BreakpointEvent):
        return {"kind": "breakpoint", "breakpoints": [b.number for b in event.breakpoints]}
    if isinstance(event, gdb.SignalEvent):
        return {"kind": "signal", "signal": event.stop_signal}
    return {"kind": "stop"}


def _set_state(state: str, **extra) -> None:
    SESSION.state = state
    _broadcast("inferior.state", {"state": state, "stop_id": SESSION.stop_id, "pid": api.pid(), **extra})


def run_handler(h, sid: int, reason: dict) -> None:
    ctx = StopContext(stop_id=sid, reason=reason, prev=SESSION.slices.get(h.name))
    t0 = time.perf_counter()
    try:
        data = h.fn(ctx)
    except Exception as e:  # noqa: BLE001 - one failing slice must not stop the others
        ms = round((time.perf_counter() - t0) * 1000, 2)
        _broadcast("state.error", {
            "stop_id": sid, "slice": h.name, "ms": ms,
            "error": f"{type(e).__name__}: {e}", "traceback": traceback.format_exc(limit=6),
        })
        return
    ms = round((time.perf_counter() - t0) * 1000, 2)
    SESSION.slices[h.name] = data
    SESSION.timings[h.name] = ms
    _broadcast("state.update", {
        "stop_id": sid, "slice": h.name, "data": data, "ms": ms, "slow": ms > h.budget_ms,
    })


def fan_out(reason: dict) -> None:
    """Run every @on_stop handler and push each slice as soon as it is ready."""
    if api.inferior_state() != "stopped":
        return  # resumed again before we got here (e.g. `pio run -b` startup)
    SESSION.stop_id += 1
    sid = SESSION.stop_id
    SESSION.reason = reason
    try:
        pc = api.hx(api.pc())
    except Exception:  # noqa: BLE001
        pc = None
    _set_state("stopped", reason=reason, pc=pc)
    for h in REGISTRY.ordered_stop_handlers():
        if h.lazy and not SESSION.wanted.get(h.name):
            SESSION.slices.pop(h.name, None)  # stale once we skip a stop
            continue
        run_handler(h, sid, reason)


def drop_client(client_id: int) -> None:
    """A UI disconnected (closed or reloaded): forget its lazy-slice subscriptions."""
    for clients in SESSION.wanted.values():
        clients.discard(client_id)


def refresh_slice(name: str) -> None:
    """Compute one slice now for the current stop (a window just opened)."""
    h = REGISTRY.stop_handlers.get(name)
    if h is not None and api.inferior_state() == "stopped" and SESSION.stop_id:
        run_handler(h, SESSION.stop_id, SESSION.reason or {"kind": "stop"})


def refresh_all(kind: str = "edit") -> None:
    """Memory or registers were edited: recompute everything as a new stop."""
    fan_out({"kind": kind})


def _on_stop(event) -> None:
    reason = _describe(event)
    gdb.post_event(lambda: fan_out(reason))


def _on_cont(event) -> None:
    if SESSION.state != "running":
        _set_state("running")


def _on_exit(event) -> None:
    code = getattr(event, "exit_code", None)
    SESSION.exit_code = code
    _set_state("exited", exit_code=code)


def _on_new_objfile(event) -> None:
    _broadcast("objfiles.changed", {"filename": event.new_objfile.filename})


_HOOKS = [
    (gdb.events.stop, _on_stop),
    (gdb.events.cont, _on_cont),
    (gdb.events.exited, _on_exit),
    (gdb.events.new_objfile, _on_new_objfile),
]


def install(broadcast: Broadcast) -> None:
    global _broadcast
    _broadcast = broadcast
    for registry, fn in _HOOKS:
        registry.connect(fn)
    # Attached to an already-stopped process (e.g. bridge loaded mid-session).
    state = api.inferior_state()
    SESSION.state = state
    if state == "stopped":
        gdb.post_event(lambda: fan_out({"kind": "attach"}))


def uninstall() -> None:
    for registry, fn in _HOOKS:
        try:
            registry.disconnect(fn)
        except Exception:  # noqa: BLE001
            pass
