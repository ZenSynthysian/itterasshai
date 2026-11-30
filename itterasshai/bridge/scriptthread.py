"""Running the exploit script off GDB's thread, so GDB keeps handling events meanwhile.

The script used to run on GDB's main thread. While a statement waited for output (recvuntil),
GDB couldn't process anything: a breakpoint hit in the program (the payload checker's silent
ones, or yours) left the program stopped mid-trap, and pwnio's waits return early when the
program can't progress. So the script now runs on a worker thread:

- pwnio's functions (send/recv/…) and anything else that touches GDB are handed to GDB's thread
  with gdb.post_event (call_main), one short call at a time;
- waits are sliced (50 ms per call): between slices GDB's thread is free, the breakpoint is
  handled, the program continues and its output arrives;
- print() from the worker is forwarded to GDB's console on its thread;
- statements that use `gdb`/`pwndbg` directly run on GDB's thread, as before.
"""

from __future__ import annotations

import ast
import inspect
import sys
import threading
import time

import gdb

WAITS = ("recv", "recvuntil", "recvline")
SENDS = ("send", "sendline")
OTHERS = ("clean", "interactive")
SLICE = 0.05


def on_main() -> bool:
    return threading.current_thread() is threading.main_thread()


def call_main(fn, *a, **kw):
    """Run fn on GDB's thread and return its result (or raise its exception)."""
    if on_main():
        return fn(*a, **kw)
    box: dict = {}
    done = threading.Event()

    def run():
        try:
            box["v"] = fn(*a, **kw)
        except BaseException as e:  # noqa: BLE001
            box["e"] = e
        finally:
            done.set()

    gdb.post_event(run)
    done.wait()
    if "e" in box:
        raise box["e"]
    return box.get("v")


class _ThreadedStream:
    """sys.stdout/stderr: GDB's writer on its own thread, forwarded from others."""

    def __init__(self, inner):
        self.inner = inner

    def write(self, s):
        if on_main():
            return self.inner.write(s)
        gdb.post_event(lambda: self.inner.write(s))
        return len(s)

    def flush(self):
        if on_main():
            return self.inner.flush()

    def __getattr__(self, k):
        return getattr(self.inner, k)


def _default_timeout() -> float:
    try:
        return float(call_main(gdb.parameter, "pio-timeout")) / 1000.0
    except Exception:  # noqa: BLE001
        return 2.0


def _program_stopped(ns: dict) -> bool:
    """GDB itself has the program stopped (a real stop, not one it's about to handle)."""
    def check():
        try:
            t = gdb.selected_thread()
        except gdb.error:
            return True
        return t is None or not t.is_valid() or not t.is_running()
    return call_main(check)


def _pending(ns: dict) -> bool:
    """The program is stopped in a trap GDB hasn't handled yet (it will, now that its thread is
    free): calling pwnio now would only make it print "waiting for GDB" and return."""
    st = ns.get("_run_state")
    if callable(st):
        try:
            return call_main(st) == "pending"
        except Exception:  # noqa: BLE001
            return False
    return False


def _sliced(name: str, orig, ns: dict):
    sig = inspect.signature(orig)

    def waiting(*a, **kw):
        bound = sig.bind(*a, **kw)
        total = bound.arguments.get("timeout")
        total = _default_timeout() if total is None else float(total)
        deadline = time.monotonic() + total
        while True:
            left = deadline - time.monotonic()
            if left > SLICE and _pending(ns):
                time.sleep(0.005)
                continue
            bound.arguments["timeout"] = max(0.0, min(SLICE, left))
            r = call_main(orig, *bound.args, **bound.kwargs)
            if r or left <= SLICE:
                return r
            if _program_stopped(ns):  # stopped for real (your breakpoint, a crash): as before, don't wait
                return r
            time.sleep(0.005)

    waiting.__name__, waiting.__doc__, waiting.__wrapped__ = orig.__name__, orig.__doc__, orig
    return waiting


def _on_main_wrapper(orig):
    def f(*a, **kw):
        return call_main(orig, *a, **kw)
    f.__name__, f.__doc__, f.__wrapped__ = getattr(orig, "__name__", "f"), getattr(orig, "__doc__", None), orig
    return f


def install(ns: dict):
    """Thread-aware I/O in the script's namespace. Returns an undo."""
    saved = {k: ns.get(k) for k in (*WAITS, *SENDS, "sendafter", "sendlineafter", *OTHERS)}
    if not callable(saved.get("send")):
        return lambda: None  # no pwnio: nothing to adapt
    new: dict = {}
    for k in WAITS:
        if callable(saved.get(k)):
            new[k] = _sliced(k, saved[k], ns)
    for k in (*SENDS, *OTHERS):
        if callable(saved.get(k)):
            new[k] = _on_main_wrapper(saved[k])
    recvuntil, send, sendline = new.get("recvuntil"), new.get("send"), new.get("sendline")
    if recvuntil and send and sendline:
        def sendafter(delim, data, timeout=None):
            got = recvuntil(delim, timeout=timeout)
            send(data)
            return got

        def sendlineafter(delim, data, timeout=None):
            got = recvuntil(delim, timeout=timeout)
            sendline(data)
            return got
        for f, o in ((sendafter, saved.get("sendafter")), (sendlineafter, saved.get("sendlineafter"))):
            f.__doc__ = getattr(o, "__doc__", None)
            f.__wrapped__ = o
        new["sendafter"], new["sendlineafter"] = sendafter, sendlineafter
    ns.update(new)
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _ThreadedStream(out), _ThreadedStream(err)

    def undo():
        for k, f in saved.items():
            if f is not None and ns.get(k) is new.get(k):
                ns[k] = f
        sys.stdout, sys.stderr = out, err
    return undo


_GDB_NAMES = {"gdb", "pwndbg"}


def needs_main(stmt: ast.AST) -> bool:
    """Does this statement use GDB directly (then it runs on GDB's thread)?"""
    for node in ast.walk(stmt):
        if isinstance(node, ast.Name) and node.id in _GDB_NAMES:
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            if any(n.split(".")[0] in _GDB_NAMES for n in names):
                return True
    return False
