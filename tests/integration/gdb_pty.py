"""Test helpers: pwndbg on a real pty (like the launcher) and a JSON-RPC client (like the UI)."""

from __future__ import annotations

import itertools
import json
import os
import pty
import re
import select
import subprocess
import threading
import time

from websockets.sync.client import connect

from itterasshai.launcher.ptyproc import make_controlling_tty

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
BOOT = os.path.join(ROOT, "itterasshai", "bridge", "boot.py")
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x01|\x02")
PROMPT = b"pwndbg>"


class GdbPty:
    def __init__(self, binary: str, *args: str, env: dict | None = None, timeout: float = 60):
        self.master, slave = pty.openpty()
        os.set_blocking(self.master, False)
        e = dict(os.environ, TERM="xterm-256color", COLUMNS="160", LINES="50")
        e.update(env or {})
        path = binary if os.path.isabs(binary) else os.path.join(FIXTURES, binary)
        self.proc = subprocess.Popen(
            ["pwndbg", "-q", *args, path], stdin=slave, stdout=slave, stderr=slave,
            env=e, close_fds=True, preexec_fn=make_controlling_tty,
        )
        os.close(slave)
        self.transcript = bytearray()
        self.startup = self.wait_prompt(timeout)

    def _read(self, wait: float) -> bytes:
        r, _, _ = select.select([self.master], [], [], wait)
        if not r:
            return b""
        try:
            data = os.read(self.master, 65536)
        except OSError:
            return b""
        self.transcript += data
        return data

    def wait_prompt(self, timeout: float = 30) -> str:
        out = bytearray()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            out += self._read(0.05)
            if ANSI.sub(b"", bytes(out)).rstrip().endswith(PROMPT):
                return ANSI.sub(b"", bytes(out)).decode(errors="replace")
        raise TimeoutError(f"no prompt in {timeout}s: {ANSI.sub(b'', bytes(out))[-500:]!r}\n{self.diagnose()}")

    def diagnose(self) -> str:
        """Where a stuck GDB is: kernel wait channels of it and its children, and its Python stacks."""
        import signal
        import subprocess as sp

        lines = []
        tree = sp.run(["ps", "-o", "pid,ppid,stat,wchan:32,args", "--ppid", str(self.proc.pid), "-p", str(self.proc.pid)],
                      capture_output=True, text=True).stdout
        lines.append(tree)
        for pid in [l.split()[0] for l in tree.splitlines()[1:] if l.split()]:
            for sub in sp.run(["ps", "-o", "pid,ppid,stat,wchan:32,args", "--ppid", pid], capture_output=True, text=True).stdout.splitlines()[1:]:
                lines.append("  child: " + sub)
        try:
            os.kill(self.proc.pid, signal.SIGUSR1)  # stack dump (ITTERASSHAI_DEBUG_DUMP)
            time.sleep(1.0)
            self._read(0.5)
            lines.append(ANSI.sub(b"", bytes(self.transcript[-4000:])).decode(errors="replace"))
        except OSError:
            pass
        return "\n".join(lines)

    def send(self, line: str) -> None:
        os.write(self.master, line.encode() + b"\n")

    def cmd(self, line: str, timeout: float = 30) -> str:
        self.send(line)
        return self.wait_prompt(timeout)

    def close(self) -> None:
        try:
            os.write(self.master, b"\x03kill\nquit\ny\n")
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.proc.kill()
            self.proc.wait(timeout=5)
        os.close(self.master)


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class RpcClient:
    """Minimal UI stand-in: request/response plus a log of every notification."""

    def __init__(self, url: str, **connect_kw):
        self.ws = connect(url, **connect_kw)
        self._ids = itertools.count(1)
        self._replies: dict[int, dict] = {}
        self.notes: list[dict] = []
        self._cv = threading.Condition()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        try:
            for raw in self.ws:
                msg = json.loads(raw)
                with self._cv:
                    if "id" in msg and ("result" in msg or "error" in msg):
                        self._replies[msg["id"]] = msg
                    else:
                        self.notes.append(msg)
                    self._cv.notify_all()
        except Exception:  # noqa: BLE001 - connection closed
            pass

    def call(self, method: str, timeout: float = 10, **params):
        rid = next(self._ids)
        self.ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}))
        with self._cv:
            if not self._cv.wait_for(lambda: rid in self._replies, timeout):
                raise TimeoutError(f"no reply to {method}")
            msg = self._replies.pop(rid)
        if "error" in msg:
            raise RpcError(msg["error"]["code"], msg["error"]["message"])
        return msg["result"]

    def wait_note(self, pred, timeout: float = 15, since: int = 0) -> tuple[int, dict]:
        """First notification at index >= since that matches pred → (index, message)."""
        end = time.monotonic() + timeout
        with self._cv:
            while True:
                for i in range(since, len(self.notes)):
                    if pred(self.notes[i]):
                        return i, self.notes[i]
                left = end - time.monotonic()
                if left <= 0:
                    methods = [(n["method"], n["params"].get("state") or n["params"].get("slice")) for n in self.notes]
                    raise TimeoutError(f"notification not seen; got {methods}")
                self._cv.wait(left)

    def close(self) -> None:
        self.ws.close()


def is_slice(name: str, after_stop: int = 0):
    return lambda m: (m["method"] == "state.update" and m["params"]["slice"] == name
                      and m["params"]["stop_id"] > after_stop)


def is_state(state: str):
    return lambda m: m["method"] == "inferior.state" and m["params"]["state"] == state
