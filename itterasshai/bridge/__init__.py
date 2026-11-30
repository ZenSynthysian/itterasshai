"""The part of Itterasshai that runs inside GDB.

Plugins use:

    from itterasshai.bridge import on_stop, rpc, api

`jsonrpc`, `registry` and `errors` never import `gdb`, so they can be unit-tested
outside GDB. `api` is loaded lazily because it needs GDB and pwndbg.
"""

from .registry import REGISTRY, on_stop, rpc

__all__ = ["REGISTRY", "on_stop", "rpc", "api"]


def __getattr__(name):
    # importlib, not `from . import api`: the latter asks this package for `api`
    # first, which calls __getattr__ again and recurses forever.
    if name == "api":
        import importlib

        return importlib.import_module(f"{__name__}.api")
    raise AttributeError(name)
