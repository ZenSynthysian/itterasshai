"""Run pwndbg on a pty and fan its output out to any number of browser terminals."""

from __future__ import annotations

import collections
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import termios
import threading
from typing import Callable

SCROLLBACK_BYTES = 512 * 1024


def make_controlling_tty() -> None:
    """In the child: new session with the pty (fd 0) as controlling terminal.

    Without TIOCSCTTY gdb has no controlling tty, so job control is off and a
    Ctrl-C typed in the console (\\x03) never becomes SIGINT: a foreground `run`
    could not be paused.
    """
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


class PtyProcess:
    def __init__(self, argv: list[str], env: dict, cols: int = 120, rows: int = 40):
        self.master, slave = pty.openpty()
        self._set_size(slave, cols, rows)
        self.proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave, env=env,
            close_fds=True, preexec_fn=make_controlling_tty,
        )
        os.close(slave)
        self.cols, self.rows = cols, rows
        self._subs: list[Callable[[bytes | None], None]] = []
        self._scroll: collections.deque[bytes] = collections.deque()
        self._scroll_size = 0
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self.exit_code: int | None = None
        self.exited = threading.Event()
        threading.Thread(target=self._read_loop, daemon=True, name="pty-reader").start()

    @staticmethod
    def _set_size(fd: int, cols: int, rows: int) -> None:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def resize(self, cols: int, rows: int) -> None:
        cols, rows = max(20, min(cols, 1000)), max(5, min(rows, 500))
        if (cols, rows) == (self.cols, self.rows):
            return
        self.cols, self.rows = cols, rows
        self._set_size(self.master, cols, rows)
        try:  # the session leader is gdb; tell it the window changed
            os.killpg(self.proc.pid, signal.SIGWINCH)
        except ProcessLookupError:
            pass

    def write(self, data: bytes) -> None:
        with self._write_lock:
            view = memoryview(data)
            while view:
                try:
                    n = os.write(self.master, view)
                except BlockingIOError:
                    select.select([], [self.master], [], 1)
                    continue
                except OSError:
                    return
                view = view[n:]

    def subscribe(self, fn: Callable[[bytes | None], None]) -> bytes:
        """Register fn(data) for new output (None = process ended). Returns scrollback so far."""
        with self._lock:
            self._subs.append(fn)
            return b"".join(self._scroll)

    def unsubscribe(self, fn) -> None:
        with self._lock:
            if fn in self._subs:
                self._subs.remove(fn)

    def _read_loop(self) -> None:
        while True:
            try:
                r, _, _ = select.select([self.master], [], [], 0.5)
                if not r:
                    if self.proc.poll() is not None:
                        break
                    continue
                data = os.read(self.master, 65536)
            except OSError:  # EIO: the other side closed (gdb exited)
                break
            if not data:
                break
            with self._lock:
                self._scroll.append(data)
                self._scroll_size += len(data)
                while self._scroll_size > SCROLLBACK_BYTES and len(self._scroll) > 1:
                    self._scroll_size -= len(self._scroll.popleft())
                subs = list(self._subs)
            for fn in subs:
                fn(data)
        self.exit_code = self.proc.wait()
        self.exited.set()
        with self._lock:
            subs = list(self._subs)
        for fn in subs:
            fn(None)

    def terminate(self) -> None:
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                self.proc.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
