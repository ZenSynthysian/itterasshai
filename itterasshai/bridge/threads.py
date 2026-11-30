"""Threads inside GDB must not receive the signals GDB relies on.

GDB learns that the debugged program stopped through SIGCHLD and handles Ctrl-C through SIGINT.
A plain Python thread has those signals unblocked, so the kernel may deliver them to it instead
of GDB's main thread, and GDB's event loop then sleeps through the stop: the "rare hang at
program start" (it woke up as soon as any other signal arrived). GDB's own answer is gdb.Thread,
which blocks them in new threads; this module applies the same rule to *every* thread started in
GDB's Python (ours, pwnio's reader, websockets' connection threads, plugins), by patching
threading.Thread.start once.

Threads inherit their creator's signal mask, so blocking the signals around pthread_create is
enough; the main thread's mask is restored right after (anything that arrived meanwhile stays
pending and is delivered then).
"""

from __future__ import annotations

import contextlib
import signal
import threading

GDB_SIGNALS = {signal.SIGCHLD, signal.SIGINT, signal.SIGALRM, signal.SIGWINCH, signal.SIGTERM, signal.SIGQUIT,
               signal.SIGHUP, signal.SIGTSTP, signal.SIGCONT, signal.SIGTTIN, signal.SIGTTOU, signal.SIGPROF}


@contextlib.contextmanager
def blocked_signals():
    old = signal.pthread_sigmask(signal.SIG_BLOCK, GDB_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


_PATCHED = {"done": False}


def install() -> None:
    """Make every thread started from now on in this (GDB's) interpreter signal-safe."""
    if _PATCHED["done"]:
        return
    original = threading.Thread.start

    def start(self, *a, **kw):
        with blocked_signals():
            return original(self, *a, **kw)

    threading.Thread.start = start
    _PATCHED["done"] = True


def new_threads_block_signals() -> bool:
    """For tests: does a thread started now have SIGCHLD blocked?"""
    out = {}

    def probe():
        out["blocked"] = signal.SIGCHLD in signal.pthread_sigmask(signal.SIG_BLOCK, set())

    t = threading.Thread(target=probe)
    t.start()
    t.join()
    return out["blocked"]
