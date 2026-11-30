"""Run the exploit script against the real target: a remote host:port, or the binary started on
its own (no debugger: real ASLR, like the server). Same script, same functions as pwnio
(send, sendline, recv, recvuntil, recvline, sendafter, sendlineafter, clean, interactive), on a
worker thread with no GDB involved. Output streams to the UI; afterwards (or at interactive())
the connection stays open and the UI can type into it (`cat flag`).
"""

from __future__ import annotations

import ast
import os
import pty
import select
import socket
import subprocess
import termios
import threading
import time
import traceback
import tty

from itterasshai.bridge import events
from itterasshai.bridge.core_plugins import session
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

RUN: dict = {"id": 0, "tube": None, "thread": None, "target": None, "phase": "idle"}


class Tube:
    """A socket or a pty to a process: a reader thread fills a buffer; waits use a condition."""

    def __init__(self, run: int, sock: socket.socket | None = None, proc: subprocess.Popen | None = None, fd: int | None = None):
        self.run, self.sock, self.proc, self.fd = run, sock, proc, fd
        self.buf = bytearray()
        self.cv = threading.Condition()
        self.closed = False
        threading.Thread(target=self._reader, name=f"itt-remote-{run}", daemon=True).start()

    def _read_chunk(self) -> bytes:
        if self.sock is not None:
            return self.sock.recv(65536)
        r, _, _ = select.select([self.fd], [], [], 0.2)
        if not r:
            return b"\0wait"
        try:
            return os.read(self.fd, 65536)
        except OSError:  # EIO: the process closed the pty
            return b""

    def _reader(self) -> None:
        while not self.closed:
            try:
                data = self._read_chunk()
            except OSError:
                data = b""
            if data == b"\0wait":
                continue
            if not data:
                break
            with self.cv:
                self.buf += data
                self.cv.notify_all()
            events.broadcast("remote.output", {"run": self.run, "data": data.decode("latin-1")})
        with self.cv:
            self.closed = True
            self.cv.notify_all()
        events.broadcast("remote.closed", {"run": self.run, "code": self.proc.poll() if self.proc else None})

    def write(self, data: bytes) -> None:
        if self.closed:
            raise EOFError("the connection is closed")
        events.broadcast("remote.input", {"run": self.run, "data": data.decode("latin-1")})
        if self.sock is not None:
            self.sock.sendall(data)
        else:
            os.write(self.fd, data)

    def wait_for(self, find, timeout: float):
        deadline = time.monotonic() + timeout
        with self.cv:
            while True:
                end = find(self.buf)
                if end is not None:
                    return end
                left = deadline - time.monotonic()
                if left <= 0 or self.closed:
                    return find(self.buf)
                self.cv.wait(min(left, 0.1))

    def take(self, n: int) -> bytes:
        with self.cv:
            out = bytes(self.buf[:n])
            del self.buf[:n]
            return out

    def close(self) -> None:
        self.closed = True
        try:
            if self.sock is not None:
                self.sock.close()
            if self.proc is not None:
                self.proc.kill()
                self.proc.wait(timeout=2)
            if self.fd is not None:
                os.close(self.fd)
        except (OSError, subprocess.TimeoutExpired):
            pass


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
    raise TypeError(f"can't send a {type(x).__name__}")


class _Interactive(Exception):
    """interactive(): stop running the script, keep the connection for the UI to type into."""


def _api(t: Tube, default_timeout: float) -> dict:
    to = lambda v: default_timeout if v is None else float(v)  # noqa: E731

    def send(data):
        t.write(_to_bytes(data))

    def sendline(data=b""):
        t.write(_to_bytes(data) + b"\n")

    def recv(numb=4096, timeout=None):
        end = t.wait_for(lambda b: min(len(b), numb) if b else None, to(timeout))
        return t.take(end or 0)

    def recvuntil(delim, drop=False, timeout=None):
        delims = [_to_bytes(d) for d in delim] if isinstance(delim, (list, tuple)) else [_to_bytes(delim)]

        def find(b):
            hits = [(b.find(d), d) for d in delims if b.find(d) >= 0]
            if not hits:
                return None
            i, d = min(hits)
            return i + len(d)
        end = t.wait_for(find, to(timeout))
        if end is None:
            return b""  # timeout: the data stays in the buffer (like pwnio)
        got = t.take(end)
        if drop:
            for d in delims:
                if got.endswith(d):
                    return got[: -len(d)]
        return got

    def recvline(keepends=True, timeout=None):
        got = recvuntil(b"\n", timeout=timeout)
        return got if keepends or not got else got[:-1]

    def sendafter(delim, data, timeout=None):
        got = recvuntil(delim, timeout=timeout)
        send(data)
        return got

    def sendlineafter(delim, data, timeout=None):
        got = recvuntil(delim, timeout=timeout)
        sendline(data)
        return got

    def clean():
        return t.take(len(t.buf))

    def interactive():
        raise _Interactive()

    return dict(send=send, sendline=sendline, recv=recv, recvuntil=recvuntil, recvline=recvline,
                sendafter=sendafter, sendlineafter=sendlineafter, clean=clean, interactive=interactive)


def _helpers() -> dict:
    ns: dict = {}
    try:
        from pwnlib.util.packing import flat, p8, p16, p32, p64, u8, u16, u32, u64

        ns.update(flat=flat, p8=p8, p16=p16, p32=p32, p64=p64, u8=u8, u16=u16, u32=u32, u64=u64)
    except ImportError:
        import struct

        for bits, fmt in ((8, "B"), (16, "H"), (32, "I"), (64, "Q")):
            ns[f"p{bits}"] = lambda x, f=fmt: struct.pack("<" + f, x & ((1 << (8 * struct.calcsize(f))) - 1))
            ns[f"u{bits}"] = lambda b, f=fmt: struct.unpack("<" + f, b.ljust(struct.calcsize(f), b"\0"))[0]
    from itterasshai.bridge.cyclic import cyclic, cyclic_find

    ns.update(cyclic=cyclic, cyclic_find=cyclic_find)
    return ns


def _open(run: int, target: dict) -> Tube:
    kind = target.get("kind")
    if kind == "tcp":
        host, port = str(target.get("host") or "").strip(), int(target.get("port") or 0)
        if not host or not port:
            raise BridgeError(GDB_ERROR, "enter a host and a port")
        try:
            sock = socket.create_connection((host, port), timeout=10)
        except OSError as e:
            raise BridgeError(GDB_ERROR, f"couldn't connect to {host}:{port}: {e.strerror or e}") from None
        sock.settimeout(None)
        return Tube(run, sock=sock)
    if kind == "process":
        path = session.TARGET
        if not path:
            raise BridgeError(GDB_ERROR, "no binary")
        master, slave = pty.openpty()
        tty.setraw(slave)  # like pwntools: no echo, no line editing
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        env = {k: v for k, v in os.environ.items() if not k.startswith("ITTERASSHAI_")}
        try:
            proc = subprocess.Popen([path, *(target.get("args") or [])], stdin=slave, stdout=slave, stderr=slave,
                                    cwd=os.path.dirname(path) or None, env=env, start_new_session=True, close_fds=True)
        except OSError as e:
            os.close(master)
            os.close(slave)
            raise BridgeError(GDB_ERROR, f"couldn't start {path}: {e}") from None
        os.close(slave)
        return Tube(run, proc=proc, fd=master)
    raise BridgeError(GDB_ERROR, "target kind must be tcp or process")


def _uses_gdb(stmt: ast.AST) -> bool:
    return any(isinstance(n, ast.Name) and n.id in ("gdb", "pwndbg") for n in ast.walk(stmt))


def _worker(run: int, t: Tube, code: str, default_timeout: float) -> None:
    progress = lambda **kw: events.broadcast("remote.progress", {"run": run, **kw})  # noqa: E731

    def show(*a, sep=" ", end="\n", **_):  # print() from the script: to the remote pane, not GDB's console
        events.broadcast("remote.print", {"run": run, "text": sep.join(str(x) for x in a) + ("" if end == "\n" else end)})
    ns = {"__name__": "__exploit__", **_helpers(), **_api(t, default_timeout), "print": show}
    try:
        tree = ast.parse(code, "<exploit>")
    except SyntaxError as e:
        progress(line=e.lineno or 1, end=e.lineno or 1, status="error", error=f"SyntaxError: {e.msg}")
        progress(status="done", ok=False)
        RUN["phase"] = "open"
        return
    try:
        for stmt in tree.body:
            lo, hi = stmt.lineno, stmt.end_lineno or stmt.lineno
            if RUN["id"] != run or RUN.get("cancel") == run:
                progress(status="done", ok=False, error="stopped")
                return
            progress(line=lo, end=hi, status="running")
            if _uses_gdb(stmt):
                progress(line=lo, end=hi, status="error", error="this line uses gdb/pwndbg: there's no debugger on the real target")
                progress(status="done", ok=False)
                return
            try:
                if isinstance(stmt, ast.Expr):
                    v = eval(compile(ast.Expression(stmt.value), "<exploit>", "eval"), ns)
                    shown = None if v is None else repr(v)[:400]
                    progress(line=lo, end=hi, status="ok", value=shown)
                    if shown is not None:
                        events.broadcast("remote.print", {"run": run, "text": shown})
                else:
                    exec(compile(ast.Module([stmt], type_ignores=[]), "<exploit>", "exec"), ns)
                    progress(line=lo, end=hi, status="ok")
            except _Interactive:
                progress(line=lo, end=hi, status="ok")
                progress(status="done", ok=True, interactive=True)
                return
            except Exception as e:  # noqa: BLE001
                tb = traceback.format_exception_only(type(e), e)[-1].strip()
                progress(line=lo, end=hi, status="error", error=tb)
                progress(status="done", ok=False, error=tb)
                return
        progress(status="done", ok=True)
    finally:
        if RUN["id"] == run:
            RUN["phase"] = "open" if not t.closed else "closed"


@rpc("remote.run")
def remote_run(params: dict) -> dict:
    """{code, target: {kind: "tcp", host, port} | {kind: "process", args?}, timeout?: seconds}"""
    remote_stop({})
    RUN["id"] += 1
    run = RUN["id"]
    target = params.get("target") or {}
    t = _open(run, target)
    import gdb

    try:
        default = max(float(gdb.parameter("pio-timeout")) / 1000.0, 2.0)
    except Exception:  # noqa: BLE001
        default = 3.0
    if params.get("timeout"):
        default = float(params["timeout"])
    RUN.update(tube=t, target=target, phase="running")
    th = threading.Thread(target=_worker, args=(run, t, str(params.get("code", "")), default), name=f"itt-remote-run-{run}", daemon=True)
    RUN["thread"] = th
    th.start()
    label = f"{target.get('host')}:{target.get('port')}" if target.get("kind") == "tcp" else f"{os.path.basename(session.TARGET or '?')} (no debugger)"
    return {"run": run, "target": label, "pid": t.proc.pid if t.proc else None}


@rpc("remote.send", main_thread=False)
def remote_send(params: dict) -> dict:
    """{data}: type into the open connection (latin-1 text; the UI adds the newline)."""
    t = RUN.get("tube")
    if t is None or t.closed:
        raise BridgeError(GDB_ERROR, "no open connection")
    t.write(str(params.get("data", "")).encode("latin-1", errors="replace"))
    return {"ok": True}


@rpc("remote.stop", main_thread=False)
def remote_stop(params: dict) -> dict:
    t = RUN.get("tube")
    RUN["cancel"] = RUN["id"]
    if t is not None:
        t.close()
    RUN.update(tube=None, phase="idle")
    return {"ok": True}


@rpc("remote.status", main_thread=False)
def remote_status(params: dict) -> dict:
    t = RUN.get("tube")
    return {"run": RUN["id"], "phase": RUN["phase"], "open": bool(t and not t.closed), "target": RUN.get("target")}
