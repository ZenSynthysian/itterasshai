"""Built-in slices and RPC methods. They use the same API as user plugins."""

import importlib

CORE = ["session", "regs", "views", "memory", "breakpoints", "control", "heap", "frame", "record", "exploit", "payload", "remote", "rop", "libcx", "fmt", "seccomp", "decomp", "recon", "watch", "rr", "types", "io", "plugins"]  # plugins last: user plugins load after the core


def load_core() -> None:
    for name in CORE:
        importlib.import_module(f"{__name__}.{name}")
