"""one_gadget (parsed, conditions checked at the stop) and libc identification from leaks."""

import os

import pytest

from .gdb_pty import is_slice

DEBIAN_LIBC = os.path.expanduser("~/Documents/ctf/universectf/pwn/freightyard/libc.so.6")


def stopped_in_main(bridge):
    b = bridge("calls")
    c = b.client()
    b.gdb.cmd("break main")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def addr(b, expr):
    return int(b.gdb.cmd(f"p/x (long){expr}").split("=")[1].split()[0], 16)


def test_identify_the_loaded_libc_from_two_leaks(bridge):
    b, c = stopped_in_main(bridge)
    leaks = {"puts": hex(addr(b, "&puts")), "printf": hex(addr(b, "&printf"))}
    r = c.call("libc.identify", leaks=leaks)
    assert r["checked"] >= 1 and r["matches"], r
    m = r["matches"][0]
    assert os.path.realpath(m["path"]) == os.path.realpath(c.call("libc.info")["loaded"])
    assert m["base"] == c.call("libc.info")["base"] and "system" in m["useful"]
    # A wrong leak: no consistent base.
    bad = dict(leaks, printf=hex(int(leaks["printf"], 16) + 0x10))
    assert c.call("libc.identify", leaks=bad)["matches"] == []


def test_one_gadget_live_on_the_loaded_libc(bridge):
    b, c = stopped_in_main(bridge)
    r = c.call("onegadget.list")
    assert r["live"] and r["base"] and r["tool"]
    for g in r["gadgets"]:  # (this machine's glibc may have none: then the list is empty)
        assert g["addr"] == hex(int(r["base"], 16) + int(g["offset"], 16))
        assert g["verdict"] in ("ok", "fail", "unknown") and all(ch["state"] in ("ok", "fail", "unknown") for ch in g["checks"])


@pytest.mark.skipif(not os.path.exists(DEBIAN_LIBC), reason="sample Debian libc not present")
def test_one_gadget_parses_a_ctf_libc(bridge):
    b, c = stopped_in_main(bridge)
    r = c.call("onegadget.list", path=DEBIAN_LIBC)
    assert not r["live"] and len(r["gadgets"]) >= 3
    g = next(x for x in r["gadgets"] if x["offset"] == "0xd515f")
    assert "execve" in g["call"] and any("writable" in ch["text"] for ch in g["checks"])
