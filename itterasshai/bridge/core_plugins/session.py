"""session.hello and state.snapshot."""

from itterasshai import __version__
from itterasshai.bridge import api
from itterasshai.bridge.events import SESSION
from itterasshai.bridge.registry import REGISTRY, rpc

PROTOCOL = 1

# The binary GDB was started with. `file` follows GDB's current program, which changes when the
# debuggee execs (an exploit's system("/bin/sh")); per-binary UI state keys on this instead.
TARGET = api.progfile()


@rpc("session.hello")
def hello(params: dict) -> dict:
    return {
        "protocol": PROTOCOL,
        "bridge": __version__,
        **api.versions(),
        "arch": api.arch(),
        "pid": api.pid(),
        "file": api.progfile(),
        "target": TARGET or api.progfile(),
        "state": SESSION.state,
        "stop_id": SESSION.stop_id,
        "slices": [h.name for h in REGISTRY.ordered_stop_handlers()],
        "methods": sorted(REGISTRY.rpcs),
    }


@rpc("state.snapshot", main_thread=False)
def snapshot(params: dict) -> dict:
    """Last known state of every slice. Doesn't touch GDB, so it also works while running."""
    return SESSION.snapshot()
