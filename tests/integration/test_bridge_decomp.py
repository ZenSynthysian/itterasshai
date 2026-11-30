"""Decompiler: pseudo-C at pc (PIE at its real base, the current line marked), and by name."""

import shutil

import pytest

from .gdb_pty import is_slice

pytestmark = pytest.mark.skipif(not (shutil.which("r2") or shutil.which("radare2")), reason="radare2 not installed")


def test_function_at_pc_on_a_pie_binary(bridge):
    b = bridge("calls_hardened")
    c = b.client()
    b.gdb.cmd("break calls.c:22")  # strcpy(buf, src) in vuln
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    r = c.call("decomp.function")
    assert r["func"] == "vuln" and r["start"].startswith("0x5555")  # loaded at the real base
    cur = r["lines"][r["current"]]
    assert "strcpy" in cur["text"]
    # pc is on the argument setup; the line is anchored on the call just after it
    assert any(int(a, 16) >= int(r["at"], 16) for a in cur["addrs"])
    assert any("void vuln" in l["text"] for l in r["lines"])


def test_named_function(bridge):
    b = bridge("pwnme")
    c = b.client()
    b.gdb.cmd("break main")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    r = c.call("decomp.function", func="vuln")
    text = "\n".join(l["text"] for l in r["lines"])
    assert r["current"] is None and "read(0" in text and "0x200" in text and "sym." not in text
