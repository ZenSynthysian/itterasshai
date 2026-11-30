"""
pwnio: send data to and receive data from the program being debugged, straight
from the pwndbg prompt, pwntools style.

    pwndbg> pio run                 run the program (stdin/stdout through a pty)
    pwndbg> pio run -b              run it in the background; the prompt stays usable
    pwndbg> recvuntil b"leak: "
    pwndbg> pi leak = int(recvline(), 16)
    pwndbg> sendline b"A"*40 + p64(leak)
    pwndbg> interactive             connect the terminal to the program

The arguments of send/recv are Python expressions evaluated in the same
namespace as `pi`, and every function can also be called from `pi`/`ipi`.
"""

from __future__ import annotations

import fcntl
import os
import select
import sys
import termios
import threading
import time
import tty

import __main__
import gdb

NS = __main__.__dict__


# ---------------------------------------------------------------- parameter


class _TimeoutParam(gdb.Parameter):
    """Timeout for recv/recvuntil/recvline, in milliseconds."""

    set_doc = "Set the pio recv timeout (milliseconds)."
    show_doc = "Show the pio recv timeout (milliseconds)."

    def __init__(self):
        super().__init__("pio-timeout", gdb.COMMAND_DATA, gdb.PARAM_ZUINTEGER)
        self.value = 2000


class _ShowParam(gdb.Parameter):
    """Show new program output every time the prompt appears."""

    set_doc = "Set whether new program output is shown automatically."
    show_doc = "Show whether new program output is shown automatically."

    def __init__(self):
        super().__init__("pio-show-output", gdb.COMMAND_DATA, gdb.PARAM_BOOLEAN)
        self.value = True


P_TIMEOUT = _TimeoutParam()
P_SHOW = _ShowParam()


# ------------------------------------------------------------------- display


def _c(code, s):
    return f"\x1b[{code}m{s}\x1b[0m"


def _info(msg):
    gdb.write(_c("36", "[pio] ") + msg + "\n")


def _warn(msg):
    gdb.write(_c("33", "[pio] ") + msg + "\n")


def _render(data: bytes) -> str:
    """Show bytes as text, unprintable bytes as \\xNN."""
    out = []
    for b in data:
        if b in (0x0A, 0x09) or 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append(_c("35", f"\\x{b:02x}"))
    return "".join(out)


# ---------------------------------------------------------------- inferior


def _pid() -> int:
    try:
        return gdb.selected_inferior().pid
    except gdb.error:
        return 0


def _proc_state(pid: int) -> str:
    """State letter from /proc/<pid>/stat: R, S, t (stopped by ptrace), Z, ..."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _gdb_thinks_running() -> bool:
    try:
        t = gdb.selected_thread()
    except gdb.error:
        return False
    return t is not None and t.is_valid() and t.is_running()


def _run_state() -> str:
    """
    "running" : the program is running and can produce output
    "stopped" : the program is stopped and GDB knows it (breakpoint, Ctrl+C, ...)
    "pending" : GDB thinks the program is running, but it is stopped waiting for
                GDB to handle an event (signal, library load, new thread).
                GDB can only handle it after the current command finishes.
    "none"    : no process
    """
    pid = _pid()
    if not pid:
        return "none"
    if not _gdb_thinks_running():
        return "stopped"
    st = _proc_state(pid)
    if st in ("", "Z", "X"):
        return "none"
    if st in ("t", "T"):
        return "pending"
    return "running"


def _program_can_progress() -> bool:
    return _run_state() == "running"


# -------------------------------------------------------------------- tube


class Tube:
    """Raw-mode pseudo-terminal that serves as the program's stdin/stdout/stderr."""

    def __init__(self):
        self.master, self.slave_fd = os.openpty()
        # Raw mode: no echo, no line buffering, \x03/\x7f/\x04 are passed through.
        tty.setraw(self.slave_fd)
        self.slave = os.ttyname(self.slave_fd)
        self._nonblock(self.master)

        self.rbuf = bytearray()  # program output not taken by recv yet
        self.shown = 0  # how many leading bytes of rbuf were already shown
        self.wbuf = bytearray()  # data to send that hasn't reached the kernel yet
        self.sent = 0
        self.lock = threading.Condition()

        self._wake_r, self._wake_w = os.pipe()
        self._nonblock(self._wake_r)
        self._nonblock(self._wake_w)
        self.closed = False
        self.thread = threading.Thread(target=self._loop, name="pwnio", daemon=True)
        self.thread.start()

    @staticmethod
    def _nonblock(fd):
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)

    def _wake(self):
        try:
            os.write(self._wake_w, b"x")
        except OSError:
            pass

    # Called with the lock held.
    def _read_locked(self) -> bool:
        got = False
        while True:
            try:
                data = os.read(self.master, 65536)
            except (BlockingIOError, OSError):
                break
            if not data:
                break
            self.rbuf += data
            got = True
        if got:
            self.lock.notify_all()
        return got

    def _write_locked(self):
        while self.wbuf:
            try:
                n = os.write(self.master, self.wbuf)
            except (BlockingIOError, OSError):
                break
            del self.wbuf[:n]
            self.sent += n

    def _loop(self):
        # This thread only touches fds and buffers; it never calls the gdb API.
        while not self.closed:
            with self.lock:
                want_write = bool(self.wbuf)
            try:
                r, w, _ = select.select(
                    [self.master, self._wake_r], [self.master] if want_write else [], [], 0.5
                )
            except (OSError, ValueError):
                return
            if self._wake_r in r:
                try:
                    os.read(self._wake_r, 4096)
                except OSError:
                    pass
            with self.lock:
                if self.master in r:
                    self._read_locked()
                if w:
                    self._write_locked()

    def drain(self):
        with self.lock:
            self._read_locked()

    def send(self, data: bytes):
        with self.lock:
            self.wbuf += data
            self._write_locked()
            pending = len(self.wbuf)
        if pending:
            self._wake()
        return pending

    def take(self, n: int) -> bytes:
        """Take the first n bytes of rbuf (lock held)."""
        data = bytes(self.rbuf[:n])
        del self.rbuf[:n]
        self.shown = max(0, self.shown - n)
        return data

    def wait_for(self, find, timeout_s: float):
        """Wait until find(rbuf) returns an end index (not None)."""
        self.drain()
        deadline = time.monotonic() + timeout_s
        with self.lock:
            while True:
                end = find(self.rbuf)
                if end is not None:
                    return end
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                # No point waiting while the program is stopped.
                self.lock.release()
                try:
                    moving = _program_can_progress()
                finally:
                    self.lock.acquire()
                if not moving:
                    self._read_locked()
                    end = find(self.rbuf)
                    return end
                self.lock.wait(min(remaining, 0.05))

    def new_output(self) -> bytes:
        with self.lock:
            self._read_locked()
            data = bytes(self.rbuf[self.shown :])
            self.shown = len(self.rbuf)
        return data

    def close(self):
        self.closed = True
        self._wake()
        self.thread.join(timeout=1)
        for fd in (self.master, self.slave_fd, self._wake_r, self._wake_w):
            try:
                os.close(fd)
            except OSError:
                pass


TUBE: Tube | None = None
BACKGROUND = False


def _tube() -> Tube:
    if TUBE is None:
        raise gdb.GdbError("No pio program yet. Start one with `pio run`.")
    return TUBE


# -------------------------------------------------------- pwntools-style API


def _to_bytes(x) -> bytes:
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    if isinstance(x, str):
        try:
            return x.encode("latin-1")
        except UnicodeEncodeError:
            return x.encode("utf-8")
    if isinstance(x, int):
        return str(x).encode()
    raise TypeError(f"cannot convert {type(x).__name__} to bytes")


def _timeout(timeout):
    if timeout is None:
        return P_TIMEOUT.value / 1000
    return float(timeout)


def _report_pending(pending: int):
    if pending:
        _info(f"{pending} bytes waiting for the program to read them (sent when it reads).")


def send(data):
    """Send data to the program's stdin."""
    _report_pending(_tube().send(_to_bytes(data)))


def sendline(data=b""):
    """Send data followed by a newline."""
    _report_pending(_tube().send(_to_bytes(data) + b"\n"))


def recv(numb=4096, timeout=None) -> bytes:
    """Take up to `numb` bytes of output. Waits while the buffer is empty."""
    t = _tube()
    end = t.wait_for(lambda b: min(len(b), numb) if b else None, _timeout(timeout))
    with t.lock:
        return t.take(end or 0)


def recvuntil(delim, drop=False, timeout=None) -> bytes:
    """Take output up to and including `delim`. On timeout, return b"" (the data stays in the buffer)."""
    t = _tube()
    delims = [_to_bytes(d) for d in delim] if isinstance(delim, (list, tuple)) else [_to_bytes(delim)]

    def find(buf):
        hits = [(i, len(d)) for d in delims if (i := buf.find(d)) != -1]
        if not hits:
            return None
        i, n = min(hits)
        return i + n

    end = t.wait_for(find, _timeout(timeout))
    if end is None:
        with t.lock:
            have = len(t.rbuf)
        state = {
            "stopped": "the program is stopped, continue with `c`",
            "pending": "the program is waiting for GDB to handle an event (signal/library), run this command again",
            "none": "the program is no longer running",
        }.get(_run_state(), "timeout")
        _warn(f"{delims[0]!r} not found ({state}). {have} bytes stay in the buffer.")
        return b""
    with t.lock:
        data = t.take(end)
    if drop:
        for d in delims:
            if data.endswith(d):
                return data[: -len(d)]
    return data


def recvline(keepends=True, timeout=None) -> bytes:
    """Take one line of output."""
    data = recvuntil(b"\n", timeout=timeout)
    return data if keepends else data.rstrip(b"\n")


def sendafter(delim, data, timeout=None) -> bytes:
    """recvuntil(delim), then send(data). Returns the data received."""
    got = recvuntil(delim, timeout=timeout)
    send(data)
    return got


def sendlineafter(delim, data, timeout=None) -> bytes:
    """recvuntil(delim), then sendline(data). Returns the data received."""
    got = recvuntil(delim, timeout=timeout)
    sendline(data)
    return got


def clean() -> bytes:
    """Discard all output in the buffer and return it."""
    t = _tube()
    t.drain()
    with t.lock:
        return t.take(len(t.rbuf))


def interactive():
    """Connect the terminal to the program. Ctrl+D: go back (the program keeps running). Ctrl+C: stop the program."""
    t = _tube()
    pid = _pid()
    if not pid:
        raise gdb.GdbError("The program is not running.")
    if not _gdb_thinks_running():
        gdb.execute("continue &", to_string=True)

    _info("interactive mode. Ctrl+D = back to pwndbg (the program keeps running), Ctrl+C = stop the program.")
    with t.lock:
        t.shown = 0  # also show output nobody has taken yet
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    mode = termios.tcgetattr(fd)
    mode[3] |= termios.ICANON | termios.ECHO | termios.ISIG
    termios.tcsetattr(fd, termios.TCSANOW, mode)
    reason = ""
    try:
        while True:
            with t.lock:
                t._read_locked()
                data = t.take(len(t.rbuf))
            if data:
                os.write(sys.stdout.fileno(), data)
            st = _proc_state(pid)
            if st in ("", "Z", "X"):
                reason = "the program exited"
                break
            if st in ("t", "T"):
                reason = "the program stopped (breakpoint/signal)"
                break
            r, _, _ = select.select([fd], [], [], 0.05)
            if fd in r:
                line = os.read(fd, 4096)
                if not line:
                    reason = "Ctrl+D, the program keeps running in the background"
                    break
                t.send(line)
    except KeyboardInterrupt:
        reason = "Ctrl+C, the program was stopped"
        try:
            gdb.execute("interrupt", to_string=True)
        except gdb.error:
            pass
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)
    gdb.write("\n")
    _info(f"left interactive mode ({reason}).")


API = {
    "send": send,
    "sendline": sendline,
    "sendafter": sendafter,
    "sendlineafter": sendlineafter,
    "recv": recv,
    "recvline": recvline,
    "recvuntil": recvuntil,
    "clean": clean,
    "interactive": interactive,
}


def _install_namespace():
    NS.update(API)
    try:
        from pwnlib.util.cyclic import cyclic, cyclic_find
        from pwnlib.util.packing import flat, p8, p16, p32, p64, u8, u16, u32, u64

        for k, v in dict(
            p8=p8, p16=p16, p32=p32, p64=p64, u8=u8, u16=u16, u32=u32, u64=u64,
            flat=flat, cyclic=cyclic, cyclic_find=cyclic_find,
        ).items():
            NS.setdefault(k, v)
    except ImportError:
        import struct

        for bits, fmt in ((8, "B"), (16, "H"), (32, "I"), (64, "Q")):
            NS.setdefault(f"p{bits}", lambda x, f=fmt: struct.pack("<" + f, x & ((1 << (8 * struct.calcsize(f))) - 1)))
            NS.setdefault(f"u{bits}", lambda b, f=fmt: struct.unpack("<" + f, b)[0])


# ---------------------------------------------------------------- commands


def _eval(expr: str):
    expr = expr.strip()
    if not expr:
        raise gdb.GdbError("Needs a Python expression as the argument, e.g. b\"A\"*8 + p64(0xdeadbeef)")
    try:
        return eval(expr, NS)
    except Exception as e:
        raise gdb.GdbError(f"The expression failed: {type(e).__name__}: {e}")


def _eval_args(expr: str, n: int):
    val = _eval(f"({expr},)")
    if len(val) != n:
        raise gdb.GdbError(f"Needs {n} comma-separated expressions, got {len(val)}.")
    return val


def _show_received(data: bytes):
    NS["last"] = data
    if data:
        gdb.write(_c("32", f"<< {len(data)} bytes ") + repr(data) + "\n")


def _guard(fn):
    def invoke(self, arg, from_tty):
        try:
            fn(arg)
        except gdb.GdbError:
            raise
        except (OSError, TypeError, ValueError) as e:
            raise gdb.GdbError(str(e))

    return invoke


def _command(name, doc, body):
    cls = type(
        "Cmd_" + name.replace(" ", "_"),
        (gdb.Command,),
        {"__doc__": doc, "invoke": _guard(body)},
    )
    cls(name, gdb.COMMAND_RUNNING)


_command("send", "send EXPR\nSend the value of the Python expression EXPR to the program's stdin.", lambda a: send(_eval(a)))
_command("sendline", "sendline [EXPR]\nSend EXPR followed by a newline.", lambda a: sendline(_eval(a) if a.strip() else b""))
_command(
    "sendafter",
    "sendafter DELIM, DATA\nWait until the output contains DELIM, then send DATA.",
    lambda a: _show_received(sendafter(*_eval_args(a, 2))),
)
_command(
    "sendlineafter",
    "sendlineafter DELIM, DATA\nWait until the output contains DELIM, then send DATA and a newline.",
    lambda a: _show_received(sendlineafter(*_eval_args(a, 2))),
)
_command(
    "recv",
    "recv [N]\nTake up to N bytes of output (default 4096). The result is also stored in the variable `last`.",
    lambda a: _show_received(recv(_eval(a)) if a.strip() else recv()),
)
_command("recvline", "recvline\nTake one line of output. The result is also stored in `last`.", lambda a: _show_received(recvline()))
_command(
    "recvuntil",
    "recvuntil EXPR\nTake output up to and including EXPR. The result is also stored in `last`.",
    lambda a: _show_received(recvuntil(_eval(a))),
)
_command("clean", "clean\nDiscard the output in the buffer.", lambda a: _show_received(clean()))
_command(
    "interactive",
    "interactive\nConnect the terminal to the program.\nCtrl+D goes back to pwndbg (the program keeps running), Ctrl+C stops the program.",
    lambda a: interactive(),
)


class _Pio(gdb.Command):
    """Send data to and receive data from the program in pwndbg, pwntools style.

pio run [-b] [ARGS...]   run the program; -b = in the background
pio status               state of the pty and buffers
pio close                close the pty

Data commands: send, sendline, sendafter, sendlineafter,
recv, recvline, recvuntil, clean, interactive.
Functions with the same names are available in `pi`/`ipi`."""

    def __init__(self):
        super().__init__("pio", gdb.COMMAND_RUNNING, gdb.COMPLETE_NONE, True)


_Pio()


def _confirm_off(cmd):
    old = gdb.parameter("confirm")
    gdb.execute("set confirm off")
    try:
        gdb.execute(cmd, to_string=True)
    finally:
        gdb.execute(f"set confirm {'on' if old else 'off'}")


def _pio_run(arg: str):
    global TUBE, BACKGROUND
    args = arg.split(" ", 1) if arg.strip() else []
    BACKGROUND = bool(args) and args[0] == "-b"
    rest = (args[1] if len(args) > 1 else "") if BACKGROUND else arg

    if not gdb.parameter("startup-with-shell"):
        raise gdb.GdbError("pio needs `set startup-with-shell on` to redirect stdin/stdout.")
    if _pid():
        if _gdb_thinks_running():
            _confirm_off("interrupt")
        _confirm_off("kill")
    if TUBE is not None:
        TUBE.close()
    TUBE = Tube()
    _info(f"program stdin/stdout -> {TUBE.slave}" + (" (background)" if BACKGROUND else ""))
    redir = f"{rest} < {TUBE.slave} > {TUBE.slave} 2>&1"
    if not BACKGROUND:
        gdb.execute(f"run {redir}")
        return
    # Startup (exec, ld.so, libthread_db) stops the program many times for GDB
    # to handle. Get through that phase in the foreground up to the entry point,
    # so a background recv doesn't hold up a program that is still starting.
    gdb.execute(f"starti {redir}", to_string=True)
    entry = _entry_point()
    if entry:
        gdb.execute(f"tbreak *{entry:#x}", to_string=True)
        gdb.execute("continue", to_string=True)
    if _pid() and not _gdb_thinks_running():
        gdb.execute("continue &", to_string=True)


def _entry_point() -> int:
    try:
        import pwndbg.aglib.elf

        return int(pwndbg.aglib.elf.entry())
    except Exception:
        pass
    import re

    m = re.search(r"Entry point:\s*(0x[0-9a-f]+)", gdb.execute("info files", to_string=True))
    return int(m.group(1), 16) if m else 0


def _pio_status(arg: str):
    if TUBE is None:
        _info("no pio program yet.")
        return
    t = TUBE
    t.drain()
    with t.lock:
        unread, pending, sent = len(t.rbuf), len(t.wbuf), t.sent
    pid = _pid()
    st = {"R": "running", "S": "running (waiting)", "t": "stopped", "T": "stopped"}.get(_proc_state(pid), "none")
    _info(f"pty      : {t.slave}")
    _info(f"program  : pid {pid or '-'}, {st}{', background' if BACKGROUND else ''}")
    _info(f"buffer   : {unread} bytes of output not taken yet, {pending} bytes queued to send, {sent} bytes sent")


def _pio_close(arg: str):
    global TUBE
    if TUBE is not None:
        TUBE.close()
        TUBE = None
    _info("pty closed.")


_command("pio run", "pio run [-b] [ARGS...]\nRun the program with stdin/stdout/stderr on pio's pty.\n-b runs it in the background so the prompt stays usable.", _pio_run)
_command("pio status", "pio status\nShow the state of the pty and buffers.", _pio_status)
_command("pio close", "pio close\nClose pio's pty.", _pio_close)


# ------------------------------------------------------------- prompt hook
#
# While the program runs in the background, pwndbg's prompt hook tries to read
# registers and fails with "Selected thread is running". This hook skips
# pwndbg's hook while the program runs, then shows the program's new output.

_orig_hook = None


def _prompt_hook(*a):
    global _orig_hook
    ret = None
    if _orig_hook is not None and not _gdb_thinks_running():
        ret = _orig_hook(*a)
    # pwndbg's initial_hook replaces gdb.prompt_hook at the first prompt.
    if gdb.prompt_hook is not _prompt_hook:
        _orig_hook = gdb.prompt_hook
        gdb.prompt_hook = _prompt_hook
    if TUBE is not None and P_SHOW.value:
        data = TUBE.new_output()
        if data:
            gdb.write(_c("2", "── program output ──") + "\n" + _render(data))
            if not data.endswith(b"\n"):
                gdb.write("\n")
    return ret


def _install_hook():
    global _orig_hook
    if gdb.prompt_hook is not _prompt_hook:
        _orig_hook = gdb.prompt_hook
        gdb.prompt_hook = _prompt_hook


_install_namespace()
_install_hook()
