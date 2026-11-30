"""Where stop handlers (slices) and RPC methods register. No GDB imports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class StopContext:
    stop_id: int
    reason: dict
    prev: Any = None  # this slice's result from the previous stop (None on the first)


@dataclass
class StopHandler:
    name: str
    fn: Callable[[StopContext], Any]
    order: int = 100
    budget_ms: float = 250.0
    module: str = ""
    lazy: bool = False  # only computed while some client asked for it (slices.want)


@dataclass
class RpcMethod:
    name: str
    fn: Callable[[dict], Any]
    main_thread: bool = True  # run on GDB's main thread (needed for any gdb/pwndbg call)
    module: str = ""


@dataclass
class Registry:
    stop_handlers: dict[str, StopHandler] = field(default_factory=dict)
    rpcs: dict[str, RpcMethod] = field(default_factory=dict)

    def _check_free(self, table: dict, name: str, module: str, kind: str) -> None:
        old = table.get(name)
        if old is not None and old.module != module:
            raise ValueError(f"{kind} {name!r} is already registered by {old.module}")

    def on_stop(self, name: str, *, order: int = 100, budget_ms: float = 250.0, lazy: bool = False):
        """Register fn(ctx) -> JSON-able data, run after every stop and sent as slice `name`.

        lazy=True: only run while a client wants it (e.g. the Heap window is open)."""

        def deco(fn):
            module = getattr(fn, "__module__", "")
            self._check_free(self.stop_handlers, name, module, "slice")
            self.stop_handlers[name] = StopHandler(name, fn, order, budget_ms, module, lazy)
            return fn

        return deco

    def rpc(self, name: str, *, main_thread: bool = True):
        """Register fn(params: dict) -> JSON-able result, callable from the UI as `name`."""

        def deco(fn):
            module = getattr(fn, "__module__", "")
            self._check_free(self.rpcs, name, module, "rpc method")
            self.rpcs[name] = RpcMethod(name, fn, main_thread, module)
            return fn

        return deco

    def ordered_stop_handlers(self) -> list[StopHandler]:
        return sorted(self.stop_handlers.values(), key=lambda h: (h.order, h.name))

    def unregister_module(self, module: str) -> list[str]:
        """Drop everything a module registered (used by plugin reload). Returns the names."""
        gone = [n for n, h in self.stop_handlers.items() if h.module == module]
        gone += [n for n, m in self.rpcs.items() if m.module == module]
        self.stop_handlers = {n: h for n, h in self.stop_handlers.items() if h.module != module}
        self.rpcs = {n: m for n, m in self.rpcs.items() if m.module != module}
        return gone


REGISTRY = Registry()
on_stop = REGISTRY.on_stop
rpc = REGISTRY.rpc
