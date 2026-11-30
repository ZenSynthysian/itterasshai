"""rr: record a run, then replay it in this pwndbg session with full reverse execution
(libc included, unlike GDB's own recorder on x86-64-v3 glibc).

Recording runs `rr record` on a fresh pwnio pty, so the exploit script (sendline, recvuntil, …)
and the Program I/O pane drive it exactly like a normal run. Replaying starts `rr replay` as a
gdbserver; the UI then types `target extended-remote` into the console (run control started from
a posted event can't wait for the stop), and every panel works on the replay. Reverse commands
(reverse-step, reverse-continue, …) and `run` (back to the start) are rr's.

Traces live in a per-session temp directory and are deleted when GDB exits.
"""

from __future__ import annotations

import atexit
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.core_plugins import session
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

WORK = {"dir": None}
STATE: dict = {"phase": "idle", "proc": None, "trace": None, "port": None, "tube": None, "prev_tube": None,
               "traces": [], "error": None, "exit": None}


def _workdir() -> str:
    if WORK["dir"] is None:
        WORK["dir"] = tempfile.mkdtemp(prefix="itterasshai-rr-")
        atexit.register(_cleanup)
    return WORK["dir"]


def _cleanup() -> None:
    p = STATE.get("proc")
    if p is not None and p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
    if WORK["dir"]:
        shutil.rmtree(WORK["dir"], ignore_errors=True)


def _paranoid() -> int | None:
    try:
        return int(open("/proc/sys/kernel/perf_event_paranoid").read())
    except (OSError, ValueError):
        return None


def public() -> dict:
    return {
        "available": shutil.which("rr") is not None, "paranoid": _paranoid(), "phase": STATE["phase"],
        "trace": STATE["trace"], "port": STATE["port"], "error": STATE["error"], "exit": STATE["exit"],
        "traces": [{"path": t["path"], "made": t["made"], "exit": t.get("exit"), "label": t["label"]} for t in STATE["traces"]],
    }


def _notify() -> None:
    events.broadcast("rr.state", public())


@rpc("rr.status", main_thread=False)
def rr_status(params: dict) -> dict:
    return public()


# ---------------------------------------------------------------- record

def _new_tube():
    import __main__

    tube_cls = getattr(__main__, "Tube", None)
    if tube_cls is None:
        raise BridgeError(GDB_ERROR, "pwnio is not loaded: rr recording uses pio's pty")
    return tube_cls()


def _swap_tube(tube) -> None:
    import __main__

    if STATE["prev_tube"] is None:
        STATE["prev_tube"] = getattr(__main__, "TUBE", None)
    __main__.TUBE = tube


def _watch_exit(proc, trace: dict) -> None:
    code = proc.wait()
    trace["exit"] = code
    if STATE["proc"] is proc:
        STATE["proc"] = None
        STATE["exit"] = code
        out = b""
        t = STATE.get("tube")
        if t is not None:
            with t.lock:
                out = bytes(t.rbuf[-2000:])
        fatal = b"[FATAL" in out or not os.path.exists(os.path.join(trace["path"], "version"))
        if fatal:
            msg = out.decode(errors="replace")
            i = msg.find("[FATAL")
            STATE["error"] = (msg[i:i + 400] if i >= 0 else msg[-400:]).strip() or f"rr record exited with {code}"
            STATE["traces"] = [x for x in STATE["traces"] if x is not trace]
            STATE["phase"] = "idle"
        else:
            STATE["phase"] = "recorded"
    _notify()


@rpc("rr.record")
def rr_record(params: dict) -> dict:
    """{args?: program arguments, code?: exploit script to drive it}: start `rr record`."""
    if shutil.which("rr") is None:
        raise BridgeError(GDB_ERROR, "rr is not installed")
    if STATE["phase"] in ("recording", "replaying"):
        raise BridgeError(GDB_ERROR, f"rr is already {STATE['phase']}")
    exe = session.TARGET or api.progfile()
    if not exe:
        raise BridgeError(GDB_ERROR, "no binary loaded")
    if api.inferior_state() != "none":
        try:
            gdb.execute("kill", to_string=True)  # one program at a time on the shared pty
        except gdb.error:
            pass
    tube = _new_tube()
    _swap_tube(tube)
    path = os.path.join(_workdir(), f"trace-{len(STATE['traces']) + 1}-{int(time.time())}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("ITTERASSHAI_")}
    proc = subprocess.Popen(
        ["rr", "record", "-o", path, exe, *shlex.split(str(params.get("args") or ""))],
        stdin=tube.slave_fd, stdout=tube.slave_fd, stderr=tube.slave_fd, env=env,
        cwd=os.path.dirname(os.path.abspath(exe)), start_new_session=True, close_fds=True,
    )
    trace = {"path": path, "made": time.time(), "label": os.path.basename(exe), "exit": None}
    STATE.update(phase="recording", proc=proc, trace=path, tube=tube, error=None, exit=None, port=None)
    STATE["traces"].append(trace)
    threading.Thread(target=_watch_exit, args=(proc, trace), daemon=True, name="rr-record-wait").start()
    _notify()
    run = None
    if params.get("code"):
        from itterasshai.bridge.core_plugins import exploit

        run = exploit.start_run(str(params["code"]), None, None)
    return {**public(), "run": run}


@rpc("rr.stop", main_thread=False)
def rr_stop(params: dict) -> dict:
    """Stop recording (the trace is kept: rr finishes it on SIGTERM) or end a replay."""
    p = STATE["proc"]
    if p is not None and p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait(timeout=5)
    if STATE["phase"] == "replaying":
        STATE.update(phase="idle", proc=None, port=None)
        _notify()
    return public()


# ---------------------------------------------------------------- replay

@rpc("rr.replay", main_thread=False)
def rr_replay(params: dict) -> dict:
    """{trace?}: start `rr replay` as a gdbserver; returns the port. The UI connects GDB to it
    (`target extended-remote 127.0.0.1:PORT`) by typing into the console."""
    if STATE["phase"] == "recording":
        raise BridgeError(GDB_ERROR, "still recording: stop it first")
    if STATE["phase"] == "replaying":
        rr_stop({})
    trace = params.get("trace") or (STATE["traces"][-1]["path"] if STATE["traces"] else None)
    if not trace or not os.path.isdir(trace):
        raise BridgeError(GDB_ERROR, "no rr trace yet: record one first")
    tube = STATE["tube"]
    tty = getattr(tube, "slave", None) if tube is not None and not tube.closed else None
    # -s 0: rr picks the port and prints the gdb command line once it's ready. Don't probe the
    # port: rr's server takes exactly one connection.
    cmd = ["rr", "replay", "-s", "0", "-h", "127.0.0.1"] + (["--tty", tty] if tty else []) + [trace]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    found: dict = {}
    seen: list[str] = []

    def read():
        for raw in proc.stdout:
            line = raw.decode(errors="replace")
            seen.append(line)
            m = re.search(r"target extended-remote (127\.0\.0\.1:\d+)", line)
            if m and "addr" not in found:
                found["addr"] = m.group(1)
    reader = threading.Thread(target=read, daemon=True, name="rr-replay-out")
    reader.start()
    end = time.time() + 20
    while "addr" not in found and time.time() < end and proc.poll() is None:
        time.sleep(0.05)
    if "addr" not in found:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        raise BridgeError(GDB_ERROR, f"rr replay didn't start: {''.join(seen).strip()[-400:]}")
    port = int(found["addr"].rsplit(":", 1)[1])
    STATE.update(phase="replaying", proc=proc, trace=trace, port=port, error=None)
    _notify()
    # What rr itself tells gdb to run before connecting.
    return {**public(), "connect": ["set sysroot /", "set remotetimeout 10000", f"target extended-remote {found['addr']}"]}


@rpc("rr.sync")
def rr_sync(params: dict) -> dict:
    """After the UI connected GDB to the replay: connecting doesn't raise a stop event, so
    compute every panel now (as an 'attach' stop)."""
    if api.inferior_state() == "stopped":
        events.refresh_all("attach")
    return public()


def _call_ending_at(ret: int) -> int | None:
    """The address of the `call` instruction that ends right at `ret` (its return address)."""
    b = api.function_bounds(ret)
    if b is None:
        return None
    for i in api.function_listing(int(b["start"], 16), int(b["end"], 16)):
        a = int(i["addr"], 16)
        if a + i["size"] == ret:
            return a if i["is_call"] else None
        if a >= ret:
            break
    return None


@rpc("rr.reverse_target")
def rr_reverse_target(params: dict) -> dict:
    """{kind: 'over' | 'finish'} → the call instruction to run back to, or null.

    GDB's reverse-nexti / reverse-finish across a libc call take about a minute against rr's
    server, while `tbreak *call; reverse-continue` lands on the same instruction in under a second.
      over:   pc is right after a call → that call.
      finish: the caller's call into the current function.
    """
    api.require_stopped()
    kind = params.get("kind")
    try:
        if kind == "over":
            addr = _call_ending_at(int(api.pc()))
        elif kind == "finish":
            older = gdb.selected_frame().older()
            addr = _call_ending_at(int(older.pc())) if older is not None else None
        else:
            raise BridgeError(GDB_ERROR, f"unknown kind {kind!r}")
    except gdb.error:
        addr = None
    return {"addr": api.hx(addr)}
