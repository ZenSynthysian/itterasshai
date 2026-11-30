"""pwnio is bundled (itterasshai/pwnio.py). On a fresh machine (no ~/.gdbinit: GDB's -nh) the bridge
sources the bundled copy and Program I/O works end to end. When the user's gdbinit already loads
their own pwnio, that copy is kept and the bundled one is not sourced on top of it."""

from __future__ import annotations

import base64
import json
import os
import time

import pytest

from .gdb_pty import BOOT, ROOT, GdbPty, RpcClient

BUNDLED = os.path.join(ROOT, "itterasshai", "pwnio.py")


@pytest.fixture
def gdb_with(tmp_path):
    made: list[tuple[GdbPty, RpcClient]] = []

    def start(*gdb_args: str) -> tuple[GdbPty, RpcClient]:
        info_path = tmp_path / f"info-{len(made)}.json"
        g = GdbPty("overflow", *gdb_args, "-x", BOOT, env={"ITTERASSHAI_INFO_FILE": str(info_path)})
        end = time.monotonic() + 10
        while not info_path.exists():
            assert time.monotonic() < end, "bridge did not start:\n" + g.startup[-2000:]
            time.sleep(0.05)
        info = json.loads(info_path.read_text())
        c = RpcClient(f"{info['url']}?token={info['token']}")
        made.append((g, c))
        return g, c

    yield start
    for g, c in made:
        c.close()
        g.close()


def _out(c: RpcClient) -> bytes:
    return b"".join(base64.b64decode(n["params"]["b64"]) for n in c.notes
                    if n["method"] == "io.data" and n["params"]["dir"] == "out")


def _wait_out(c: RpcClient, want: bytes) -> None:
    deadline = time.monotonic() + 20
    while want not in _out(c):
        assert time.monotonic() < deadline, _out(c)
        time.sleep(0.05)


def test_fresh_machine_uses_bundled_pwnio(gdb_with):
    g, c = gdb_with("-nh")  # no home gdbinit, so nobody loaded a pwnio before the bridge
    assert "Python Exception" not in g.startup, g.startup[-2000:]
    assert "bundled" in g.cmd("itt status")
    assert c.call("io.status")["available"] is True
    g.cmd("pio run -b", timeout=60)
    _wait_out(c, b"What's your name? ")
    assert "b\"What's your name? \"" in g.cmd('recvuntil b"name? "')  # pwnio's console functions exist
    g.cmd('sendline b"BBBB"')
    _wait_out(c, b"Hello BBBB")


def test_users_own_pwnio_is_kept(gdb_with):
    # Stands in for a gdbinit that sources the user's pwnio: loaded before the bridge starts.
    g, c = gdb_with("-nh", "-x", BUNDLED)
    assert "Python Exception" not in g.startup, g.startup[-2000:]
    assert "your own" in g.cmd("itt status")
    assert c.call("io.status")["available"] is True
