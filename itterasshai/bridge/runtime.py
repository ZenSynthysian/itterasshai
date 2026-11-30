"""Start/stop the bridge inside GDB, plus the `itt` console command."""

from __future__ import annotations

import json
import os
import secrets
import sys

import gdb

from .registry import REGISTRY

_STATE: dict | None = None


def _write_info(path: str, info: dict) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # holds the token
    with os.fdopen(fd, "w") as f:
        json.dump(info, f)
    os.replace(tmp, path)


def _set_context(on: bool) -> None:
    value = _STATE["saved_context_sections"] if on else ""
    gdb.execute(f"set context-sections {value}" if value else "set context-sections ''", to_string=True)
    _STATE["context_on"] = on


BUNDLED_PWNIO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pwnio.py")


def _ensure_pwnio() -> str:
    """Program I/O, the exploit script, payload check and rr all need pwnio's `Tube` in GDB's
    __main__. A copy the user's gdbinit already sourced wins; otherwise source the bundled one.
    Sourcing twice would re-register pwnio's `pio-*` parameters and commands, hence the check."""
    import __main__

    if hasattr(__main__, "Tube"):
        return "own"
    gdb.execute(f"source {BUNDLED_PWNIO}", to_string=True)
    return "bundled"


def start() -> dict:
    global _STATE
    if _STATE is not None:
        print(f"itterasshai: bridge already running at {_STATE['server'].url}")
        return _STATE
    if "pwndbg" not in sys.modules:
        raise gdb.GdbError("itterasshai: load pwndbg first (start GDB with the `pwndbg` launcher)")

    # Before any thread exists: threads must not steal SIGCHLD/SIGINT from GDB (see threads.py).
    from . import threads

    threads.install()

    from . import events
    from .core_plugins import load_core
    from .server import BridgeServer

    # Read our settings, then scrub them so the debugged program never inherits the
    # token: GDB passes its environment to the inferior, and CTF binaries are untrusted.
    # The launcher passes the token in a 0600 file we delete right away, never in the environment:
    # /proc/<gdb pid>/environ keeps the *original* environment even after unsetenv.
    ours = {k for k in os.environ if k.startswith("ITTERASSHAI_")}  # before any pop below
    token_file = os.environ.pop("ITTERASSHAI_TOKEN_FILE", None)
    token_from_file = None
    if token_file:
        try:
            with open(token_file) as f:
                token_from_file = f.read().strip()
            os.unlink(token_file)
        except OSError as e:
            raise gdb.GdbError(f"itterasshai: cannot read token file: {e}") from None
    token = token_from_file or os.environ.pop("ITTERASSHAI_TOKEN", None) or secrets.token_urlsafe(24)
    if os.environ.pop("ITTERASSHAI_DEBUG_DUMP", None):
        # Debugging hangs: `kill -USR1 <gdb pid>` prints every Python thread's stack to GDB's terminal.
        import faulthandler
        import signal

        faulthandler.register(signal.SIGUSR1, file=os.fdopen(os.dup(2), "w"), all_threads=True)
    port = int(os.environ.pop("ITTERASSHAI_PORT", "0"))
    info_file = os.environ.pop("ITTERASSHAI_INFO_FILE", None)
    # None of our settings reach the (untrusted) program: not the token, and not paths such as
    # ITTERASSHAI_PLUGINS / ITTERASSHAI_USER_PLUGINS either.
    ours |= {"ITTERASSHAI_TOKEN", "ITTERASSHAI_TOKEN_FILE", "ITTERASSHAI_PORT", "ITTERASSHAI_INFO_FILE"}
    for var in sorted(ours):
        gdb.execute(f"unset environment {var}", to_string=True)

    pwnio = _ensure_pwnio()
    load_core()
    server = BridgeServer(REGISTRY, token, port=port)
    server.start()

    _STATE = {
        "server": server,
        "token": token,
        "saved_context_sections": str(gdb.parameter("context-sections") or ""),
        "context_on": True,
        "pwnio": pwnio,
    }
    # Panels show what pwndbg's context would print; keep the console quiet (`itt context on` brings it back).
    _set_context(False)
    events.install(server.broadcast)
    server.on_disconnect.append(events.drop_client)

    if not gdb.parameter("startup-with-shell"):
        print("itterasshai: warning: `startup-with-shell` is off, so `pio run` (Program I/O) won't work")

    info = {"url": server.url, "port": server.port, "gdb_pid": os.getpid()}
    if not token_from_file:
        info["token"] = token  # standalone use (tests, manual): whoever started us needs it
    if info_file:
        _write_info(info_file, info)
        print(f"itterasshai: bridge listening on {server.url}")
    else:
        print(f"itterasshai: bridge listening on {server.url}?token={token}")
    ItterasshaiCommand()
    return _STATE


class ItterasshaiCommand(gdb.Command):
    """Itterasshai bridge control.

    itt status          show the bridge URL, clients and the last stop
    itt context on|off  show or hide pwndbg's context in this console
    itt plugins         list plugins (and their errors)
    itt reload          reload every plugin (saving a plugin file also reloads it)"""

    def __init__(self):
        super().__init__("itt", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        from .events import SESSION

        argv = gdb.string_to_argv(arg)
        if not argv or argv[0] == "status":
            srv = _STATE["server"]
            print(f"bridge   {srv.url}  ({len(srv.clients)} client(s))")
            print(f"state    {SESSION.state}  stop #{SESSION.stop_id}")
            print("slices   " + ", ".join(f"{k} {v}ms" for k, v in SESSION.timings.items()) or "-")
            print(f"context  {'on' if _STATE['context_on'] else 'off'} in console")
            print("pwnio    " + ("your own (from your gdbinit)" if _STATE["pwnio"] == "own" else f"bundled ({BUNDLED_PWNIO})"))
        elif argv[0] == "context" and len(argv) == 2 and argv[1] in ("on", "off"):
            _set_context(argv[1] == "on")
        elif argv[0] in ("plugins", "reload"):
            from .core_plugins import plugins

            if argv[0] == "reload":
                plugins._after_reload(plugins.load_all())
            info = plugins.public()
            print("folders  " + "  ".join(info["dirs"]))
            for p in info["plugins"]:
                mark = "ok " if p["ok"] else "ERR"
                print(f"  {mark} {p['name']:<20} views: {', '.join(p['views']) or '-'}  {p['path']}")
                if not p["ok"]:
                    print(f"      {p['error']}")
            if not info["plugins"]:
                print("  (none)")
        else:
            raise gdb.GdbError("usage: itt [status] | itt context on|off | itt plugins | itt reload")
