"""Launcher + console pty + shared Program I/O, driven over the same websockets the UI uses.

Done when: `start` typed into the browser console updates regs, and `pio run -b`
output shows up in the I/O stream *and* `recvuntil` in the console still receives it.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

import pytest
from websockets.exceptions import InvalidStatus
from websockets.sync.client import connect

from .gdb_pty import ANSI, FIXTURES, ROOT, RpcClient, is_slice, is_state


class Launcher:
    def __init__(self, tmp_path, binary: str, *args: str, port: int = 0):
        self.info_path = str(tmp_path / f"launcher-{time.monotonic_ns()}.json")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "itterasshai", "--no-open", "--port", str(port), "--info-file", self.info_path,
             binary if os.path.isabs(binary) else os.path.join(FIXTURES, binary), *args],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        end = time.monotonic() + 30
        while not os.path.exists(self.info_path):
            if time.monotonic() > end or self.proc.poll() is not None:
                raise RuntimeError("launcher did not start")
            time.sleep(0.05)
        self.info = json.load(open(self.info_path))
        self.consoles: list[Console] = []
        self.rpcs: list[RpcClient] = []

    def console(self, token=None) -> "Console":
        c = Console(f"ws://127.0.0.1:{self.info['port']}/pty/gdb?token={token or self.info['token']}")
        self.consoles.append(c)
        return c

    def rpc(self, console: "Console") -> RpcClient:
        url = console.wait_bridge_url()
        c = RpcClient(f"{url}?token={self.info['token']}")
        self.rpcs.append(c)
        return c

    def close(self):
        for c in self.rpcs:
            c.close()
        for c in self.consoles:
            c.close()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class Console:
    """What xterm.js does: raw bytes in/out plus JSON control frames."""

    def __init__(self, url: str):
        self.ws = connect(url)
        self.out = bytearray()
        self.controls: list[dict] = []
        self._cv = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            for msg in self.ws:
                with self._cv:
                    if isinstance(msg, bytes):
                        self.out += msg
                    else:
                        self.controls.append(json.loads(msg))
                    self._cv.notify_all()
        except Exception:  # noqa: BLE001
            pass

    def text(self) -> str:
        return ANSI.sub(b"", bytes(self.out)).decode(errors="replace")

    def wait(self, pred, timeout=30):
        with self._cv:
            if not self._cv.wait_for(lambda: pred(self), timeout):
                raise TimeoutError(f"console tail: {self.text()[-800:]!r} controls={self.controls[-3:]}")

    def wait_bridge_url(self, timeout=30) -> str:
        self.wait(lambda c: any(m.get("type") == "config" and m.get("bridge") for m in c.controls), timeout)
        return [m for m in self.controls if m.get("type") == "config" and m.get("bridge")][-1]["bridge"]

    def type(self, line: str, timeout=60) -> str:
        """Type a line, wait for the next prompt, return what was printed in between."""
        start = len(self.text())
        self.ws.send((line + "\n").encode())
        # A prompt after the echoed command. Not "ends with the prompt": an async event (the program
        # exiting in the background) can print right after it, which happens under load.
        self.wait(lambda c: "pwndbg>" in c.text()[start + len(line):], timeout)
        return self.text()[start:]

    def close(self):
        self.ws.close()


@pytest.fixture
def launcher(tmp_path):
    made = []

    def start(binary="overflow", *args):
        L = Launcher(tmp_path, binary, *args)
        made.append(L)
        return L

    yield start
    for L in made:
        L.close()


def io_bytes(client: RpcClient, direction: str) -> bytes:
    return b"".join(base64.b64decode(n["params"]["b64"]) for n in client.notes
                    if n["method"] == "io.data" and n["params"]["dir"] == direction)


def test_console_start_updates_regs(launcher):
    L = launcher("overflow")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    rpc = L.rpc(con)
    con.type("start")
    _, upd = rpc.wait_note(is_slice("regs"))
    rip = {r["name"]: r["value"] for r in upd["params"]["data"]["regs"]}["rip"]
    assert re.search(r"= (0x[0-9a-f]+)", con.type("p/x $pc")).group(1) == rip


def test_pio_output_reaches_pane_and_recvuntil(launcher):
    """The M2 'done when' check for the shared pty."""
    L = launcher("overflow")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    rpc = L.rpc(con)
    assert rpc.call("io.status")["available"] is True
    con.type("pio run -b")
    _, tube = rpc.wait_note(lambda m: m["method"] == "io.tube")  # announced before any output
    assert tube["params"]["pty"].startswith("/dev/pts/")
    deadline = time.monotonic() + 20
    while b"What's your name? " not in io_bytes(rpc, "out"):
        assert time.monotonic() < deadline, io_bytes(rpc, "out")
        time.sleep(0.05)
    assert "b\"What's your name? \"" in con.type('recvuntil b"name? "')  # console still gets it
    con.type('sendline b"BBBB"')
    deadline = time.monotonic() + 20
    while b"Hello BBBB" not in io_bytes(rpc, "out"):
        assert time.monotonic() < deadline, io_bytes(rpc, "out")
        time.sleep(0.05)
    assert b"BBBB\n" in io_bytes(rpc, "in")  # console sends are mirrored to the pane too
    # The console side is proven by `recvuntil` above. Nothing more is asserted on the console here:
    # the program exits right after printing, and pwnio echoes program output into the console only
    # at the next prompt, which GDB doesn't redraw after an async exit (timing-dependent).


def test_pane_input_goes_to_program(launcher):
    L = launcher("spew", "64")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    rpc = L.rpc(con)
    con.type("pio run -b 64")
    rpc.wait_note(lambda m: m["method"] == "io.data" and m["params"]["dir"] == "out")
    assert rpc.call("io.write", text="ping\n")["sent"] == 5
    deadline = time.monotonic() + 20
    while b"got:ping" not in io_bytes(rpc, "out"):
        assert time.monotonic() < deadline, io_bytes(rpc, "out")[-200:]
        time.sleep(0.05)
    hist = rpc.call("io.history", since=0)
    assert b"".join(base64.b64decode(h["b64"]) for h in hist if h["dir"] == "out").endswith(b"got:ping\n")


def test_resize_reaches_gdb(launcher):
    L = launcher("overflow")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    con.ws.send(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
    time.sleep(0.3)
    assert re.search(r"\b100\b", con.type("show width"))


def test_second_console_gets_scrollback(launcher):
    L = launcher("overflow")
    a = L.console()
    a.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    a.type("echo marker-123\\n")
    b = L.console()
    b.wait(lambda c: "marker-123" in c.text())


def test_http_and_auth(launcher):
    L = launcher("overflow")
    with urllib.request.urlopen(f"http://127.0.0.1:{L.info['port']}/?token={L.info['token']}") as r:
        assert r.status == 200 and b"<title>Itterasshai</title>" in r.read()
    with urllib.request.urlopen(f"http://127.0.0.1:{L.info['port']}/") as r:  # bare address: explained, not a hang
        assert b"old session (or has no token)" in r.read()
    with urllib.request.urlopen(f"http://127.0.0.1:{L.info['port']}/..%2f..%2f..%2fetc%2fpasswd") as r:
        assert b"root:" not in r.read()
    with pytest.raises(InvalidStatus) as e:
        connect(f"ws://127.0.0.1:{L.info['port']}/pty/gdb?token=nope")
    assert e.value.response.status_code == 403


def test_quit_ends_launcher(launcher):
    L = launcher("overflow")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    con.ws.send(b"quit\n")
    con.wait(lambda c: any(m.get("type") == "exit" for m in c.controls), 20)
    assert L.proc.wait(timeout=20) == 0


def test_token_not_in_any_process_environment(launcher):
    """Neither gdb's /proc environ (readable by the debugged program) nor the program's has the token."""
    L = launcher("overflow")
    con = L.console()
    con.wait(lambda c: c.text().rstrip().endswith("pwndbg>"))
    rpc = L.rpc(con)  # bridge up = token file consumed
    token = L.info["token"].encode()
    assert token not in open(f"/proc/{L.info['gdb_pid']}/environ", "rb").read()
    con.type("start")
    pid = int(re.search(r"process (\d+)", con.type("info inferiors")).group(1))
    assert token not in open(f"/proc/{pid}/environ", "rb").read()
    assert b"ITTERASSHAI_TOKEN=" not in open(f"/proc/{L.info['gdb_pid']}/environ", "rb").read()
    rpc.call("session.hello")


def test_old_session_link_gets_a_clear_page(launcher):
    L = launcher("overflow")
    with urllib.request.urlopen(f"http://127.0.0.1:{L.info['port']}/?token=from-yesterday") as r:
        assert b"old session" in r.read()
    with urllib.request.urlopen(f"http://127.0.0.1:{L.info['port']}/?token={L.info['token']}") as r:
        assert b"old session" not in r.read()
