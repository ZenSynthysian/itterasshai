"""Execution control and misc RPCs.

Stepping/continuing is *typed into the console pty by the UI* (via the launcher),
so GDB's prompt, history and readline behave exactly as if the user typed it.
Only things that can't be typed go through the bridge:
- exec.interrupt: pausing a background run (`pio run -b` uses `continue &`), where
  Ctrl-C at the prompt does not interrupt the program.
"""

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import REGISTRY, rpc


@rpc("exec.interrupt")
def exec_interrupt(params: dict) -> dict:
    if api.inferior_state() != "running":
        return {"ok": False, "state": api.inferior_state()}
    gdb.execute("interrupt -a", to_string=True)
    return {"ok": True}


@rpc("exec.start_plan")
def exec_start_plan(params: dict) -> dict:
    """How the UI's Start (F5) should stop early, for any binary:

    - "main":  `tbreak main` + `pio run -b` (static binaries: foreground `pio run`, because
               `starti` lands on the entry point and pio's -b startup would continue past main)
    - "libc":  stripped dynamic binary: `tbreak __libc_start_main` (pending) + `pio run -b`, then
               the UI hops to main via the first argument register ($rdi on x86-64)
    - "entry": static, no main, not PIE: `tbreak *ENTRY` + foreground `pio run` (pio's own
               `-b` startup would swallow a stop at the entry point)
    - "none":  nothing reliable (static PIE without symbols): just run; the user pauses with F6
    """
    try:
        has_main = gdb.lookup_global_symbol("main") is not None or bool(
            gdb.execute("info address main", to_string=True).strip().startswith("Symbol \"main\""))
    except gdb.error:
        has_main = False
    info = api.elf_info()
    arch = (api.arch().get("name") or "")
    if has_main:
        plan = "main"
    elif info.get("dynamic"):
        plan = "libc"
    elif info and not info.get("pie"):
        plan = "entry"
    else:
        plan = "none"
    return {"plan": plan, "entry": info.get("entry"), "pie": info.get("pie"), "dynamic": info.get("dynamic"),
            "arg0": "$rdi" if "x86-64" in arch else None}


@rpc("cmd.run")
def cmd_run(params: dict) -> dict:
    """Run a GDB/pwndbg command and return its colored output (command panels)."""
    try:
        out = gdb.execute(str(params["command"]), to_string=True)
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, str(e)) from None
    return {"output": out}


@rpc("slices.want")
def slices_want(params: dict) -> dict:
    """{slice, on}: a window that needs a lazy slice (e.g. heap) opened or closed."""
    name = str(params["slice"])
    h = REGISTRY.stop_handlers.get(name)
    if h is None:
        raise BridgeError(GDB_ERROR, f"no slice {name!r}")
    clients = events.SESSION.wanted.setdefault(name, set())
    cid = params.get("_client")
    if params.get("on", True):
        clients.add(cid)  # idempotent: re-sending after a reconnect doesn't stack up
        events.refresh_slice(name)
    else:
        clients.discard(cid)
    return {"slice": name, "wanted": len(clients)}
