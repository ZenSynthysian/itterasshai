"""rr: record a run driven by the exploit script, replay it in pwndbg, reverse into libc."""

import os
import shutil
import time
import subprocess
import tempfile

import pytest

from .gdb_pty import is_slice

RET2WIN = os.path.expanduser("~/Documents/ctf/ropemporium/ret2win/ret2win")


def _rr_works() -> str | None:
    if shutil.which("rr") is None:
        return "rr is not installed"
    # A real trace directory: with an unusable one rr dies before its perf/Zen checks and looks fine.
    with tempfile.TemporaryDirectory(prefix="itt-rr-probe-") as d:
        r = subprocess.run(["rr", "record", "-n", "-o", os.path.join(d, "trace"), "/bin/true"],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    out = r.stdout + r.stderr
    if "Zen" in out or "SpecLockMap" in out:
        return "rr needs the AMD Zen workaround (see docs/rr.md)"
    if "perf_event_paranoid" in out:
        return "rr needs kernel.perf_event_paranoid <= 1"
    if r.returncode != 0:
        return "rr cannot record here: " + (out.strip().splitlines() or ["exit %d" % r.returncode])[0][:200]
    return None


why = _rr_works() if shutil.which("rr") else "rr is not installed"
pytestmark = [pytest.mark.skipif(why is not None, reason=why or ""),
              pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")]

CODE = "recvuntil(b'> ')\nsendline(b'A'*40 + p64(0x400756))\nout = recvuntil(b'flag')\n"


def test_record_with_script_then_replay_and_reverse_into_libc(bridge):
    b = bridge(RET2WIN)
    c = b.client()
    r = c.call("rr.record", code=CODE)
    assert r["phase"] == "recording" and r["run"]
    _, m = c.wait_note(lambda n: n["method"] == "rr.state" and n["params"]["phase"] == "recorded", timeout=60)
    assert m["params"]["error"] is None and len(m["params"]["traces"]) == 1
    assert "Well done" in b.gdb.cmd("pi print(out)")  # the script drove the recorded run

    s = c.call("rr.replay", timeout=30)
    assert s["phase"] == "replaying" and s["connect"][-1].startswith("target extended-remote 127.0.0.1:")
    for cmd in s["connect"]:
        b.gdb.cmd(cmd, 60)
    n = len(c.notes)
    c.call("rr.sync")
    c.wait_note(is_slice("disasm"), since=n, timeout=20)  # panels computed for the replay

    b.gdb.cmd("break *0x400749", 30)  # just after `call read@plt` in pwnme
    b.gdb.cmd("continue", 60)
    assert "pwnme+97" in b.gdb.cmd("x/i $pc")
    out = b.gdb.cmd("reverse-stepi", 60)
    assert "in read ()" in out and "libc" in out  # backwards *into libc*: GDB's recorder can't here
    # Out of read, backwards, the fast way the UI uses (GDB's reverse-finish takes ~1 min here).
    t = c.call("rr.reverse_target", kind="finish")
    assert t["addr"] == "0x400744"  # the `call read@plt` in pwnme
    t0 = time.monotonic()
    b.gdb.cmd(f"tbreak *{t['addr']}", 30)
    b.gdb.cmd("reverse-continue", 60)
    assert time.monotonic() - t0 < 10
    assert "pwnme + 92" in b.gdb.cmd("info symbol $pc")
    # Back over a call: from just after it, the call itself.
    b.gdb.cmd("stepi", 30)  # into read@plt
    b.gdb.cmd("finish", 60)  # back at pwnme+97, right after the call
    assert c.call("rr.reverse_target", kind="over")["addr"] == "0x400744"

    b.gdb.cmd("disconnect", 30)
    st = c.call("rr.stop", timeout=20)
    assert st["phase"] == "idle"


def test_record_interactive_then_stop_keeps_the_trace(bridge):
    b = bridge(RET2WIN)
    c = b.client()
    c.call("rr.record")
    c.wait_note(lambda n: n["method"] == "io.data" and "input" in __import__("base64").b64decode(n["params"]["b64"]).decode(errors="replace"), timeout=30)
    st = c.call("rr.stop", timeout=30)
    _, m = c.wait_note(lambda n: n["method"] == "rr.state" and n["params"]["phase"] in ("recorded", "idle"), timeout=30)
    assert m["params"]["phase"] == "recorded", m["params"]
    assert os.path.isdir(m["params"]["traces"][-1]["path"])
