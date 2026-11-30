"""itterasshai: start pwndbg with the bridge and open the GUI.

    itterasshai ./binary [args...]
    itterasshai --no-open ./binary
    itterasshai --ui-dev http://127.0.0.1:5173 ./binary     (Vite dev server)
    itterasshai doctor                                     (check the setup)
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import time
import webbrowser
from urllib.parse import quote

from . import paths
from .ptyproc import PtyProcess
from .server import LauncherServer

ROOT = paths.ROOT
BOOT = paths.BOOT
UI_DIST = os.path.join(ROOT, "ui", "dist")
DEFAULT_PORT = 47330


def parse_args(argv):
    p = argparse.ArgumentParser(prog="itterasshai", description="pwndbg GUI",
                                epilog="`itterasshai doctor` checks the setup (pwndbg, the bridge's modules, the UI build, extras).")
    p.add_argument("binary", nargs="?", help="program to debug")
    p.add_argument("args", nargs=argparse.REMAINDER, help="arguments for the program")
    p.add_argument("--port", type=int, default=None,
                   help=f"launcher port (default: {DEFAULT_PORT}, or random if busy; 0 = random). A fixed port keeps "
                        "the same browser origin, so theme, layout and window positions persist between sessions")
    p.add_argument("--no-open", action="store_true", help="don't open a browser")
    p.add_argument("--ui-dev", metavar="URL", help="use a Vite dev server instead of ui/dist")
    p.add_argument("--info-file", help="write {url, token, ...} as JSON here (for tests/tools)")
    p.add_argument("--gdb", default="pwndbg", help="debugger command (default: pwndbg)")
    p.add_argument("-x", dest="extra", action="append", default=[], help="extra GDB script to source")
    return p.parse_args(argv)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["doctor"] and not os.path.exists("doctor"):  # (a binary called ./doctor still runs)
        from .doctor import run

        rest = parse_args(argv[1:])
        return run(rest.gdb, rest.port or DEFAULT_PORT)
    a = parse_args(argv)
    gdb = shutil.which(a.gdb)
    if gdb is None:
        print(f"itterasshai: {a.gdb!r} not found on PATH (is pwndbg installed? `itterasshai doctor` checks the setup)", file=sys.stderr)
        return 2
    if not a.ui_dev and paths.ui_dist() is None:
        print(f"itterasshai: the UI isn't built ({UI_DIST} is missing). Run `make ui` in {ROOT}", file=sys.stderr)
        return 2

    token = secrets.token_urlsafe(24)
    workdir = tempfile.mkdtemp(prefix="itterasshai-")
    bridge_info = os.path.join(workdir, "bridge.json")
    token_file = os.path.join(workdir, "token")
    fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    # Only paths in the environment; the bridge reads and deletes the token file at boot.
    env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor",
               ITTERASSHAI_TOKEN_FILE=token_file, ITTERASSHAI_INFO_FILE=bridge_info,
               # Modules GDB's Python lacks (websockets, jedi, pyflakes) come from our own install.
               ITTERASSHAI_SITE=os.pathsep.join(paths.site_dirs()))

    argv_gdb = [gdb, "-q", "-x", BOOT]
    for extra in a.extra:
        argv_gdb += ["-x", extra]
    if a.binary:
        argv_gdb += ["--args", a.binary, *a.args] if a.args else [a.binary]
    pty = PtyProcess(argv_gdb, env)

    ui_dir = None if a.ui_dev else UI_DIST
    if a.port is None:
        try:
            server = LauncherServer(pty, token, ui_dir, port=DEFAULT_PORT)
        except OSError:  # another session already has it: still works, just without saved prefs
            print(f"itterasshai: port {DEFAULT_PORT} is busy (another session?); using a random port, "
                  "so saved theme/layout won't apply in this tab", flush=True)
            server = LauncherServer(pty, token, ui_dir, port=0)
    else:
        server = LauncherServer(pty, token, ui_dir, port=a.port)
    server.serve_in_thread()
    if a.ui_dev:
        launcher_ws = f"ws://{server.host}:{server.port}"
        url = f"{a.ui_dev.rstrip('/')}/?launcher={quote(launcher_ws)}&token={token}"
    else:
        url = f"{server.http_url}/?token={token}"

    def wait_bridge():
        end = time.monotonic() + 120
        while time.monotonic() < end and not pty.exited.is_set():
            if os.path.exists(bridge_info):
                with open(bridge_info) as f:
                    info = json.load(f)
                os.unlink(bridge_info)  # it holds the token; we have what we need
                server.set_bridge(info["url"])
                return
            time.sleep(0.05)

    threading.Thread(target=wait_bridge, daemon=True).start()

    if a.info_file:
        tmp = a.info_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"url": url, "http": server.http_url, "port": server.port, "token": token,
                       "gdb_pid": pty.proc.pid}, f)
        os.replace(tmp, a.info_file)

    print(f"itterasshai: open {url}", flush=True)
    if not a.no_open:
        webbrowser.open(url)

    def stop(*_):
        pty.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    pty.exited.wait()
    time.sleep(0.2)  # let the exit message reach the browser
    server.shutdown()
    shutil.rmtree(workdir, ignore_errors=True)
    print(f"itterasshai: gdb exited ({pty.exit_code})", flush=True)
    return 0 if pty.exit_code in (0, None) else pty.exit_code


if __name__ == "__main__":
    sys.exit(main())
