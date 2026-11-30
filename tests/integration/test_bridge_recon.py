"""Recon: checksec, the GOT, libc offsets/base, ROP gadgets, watch expressions."""

import base64
import os

import pytest

from .gdb_pty import is_slice

RET2WIN = os.path.expanduser("~/Documents/ctf/ropemporium/ret2win/ret2win")
need_ret2win = pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")


def stop_at(bridge, binary, where):
    b = bridge(binary)
    c = b.client()
    b.gdb.cmd(f"break {where}")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def test_checksec_before_run(bridge):
    weak = bridge("calls_nodbg").client().call("bin.checksec")
    assert weak["pie"] is False and weak["canary"] is False and weak["nx"] is True and not weak["static"]
    hard = bridge("calls_hardened").client().call("bin.checksec")
    assert hard["pie"] is True and hard["canary"] is True and hard["relro"] == "full" and hard["nx"] is True
    assert bridge("calls_stripped").client().call("bin.checksec")["stripped"] is True


@need_ret2win
def test_got_states_and_writability(bridge):
    b, c = stop_at(bridge, RET2WIN, "pwnme")
    g = {e["name"]: e for e in c.call("got.list")["entries"]}
    assert g["puts"]["kind"] == "jump" and g["puts"]["state"] == "resolved" and g["puts"]["target"].startswith("puts")
    assert g["read"]["state"] == "lazy"  # not called yet at pwnme's start
    assert g["puts"]["writable"] is True  # partial RELRO
    assert c.call("got.list")["relro"] == "partial"


def test_got_full_relro_is_read_only(bridge):
    b, c = stop_at(bridge, "calls_hardened", "vuln")
    entries = c.call("got.list")["entries"]
    assert entries and all(e["writable"] is False for e in entries if e["writable"] is not None)


def test_libc_info_offsets_match_memory(bridge):
    b, c = stop_at(bridge, "calls", "main")
    li = c.call("libc.info")
    assert li["loaded"] and li["base"] and int(li["base"], 16) & 0xFFF == 0
    binsh = int(li["base"], 16) + int(li["symbols"]["/bin/sh"], 16)
    assert base64.b64decode(c.call("mem.read", addr=hex(binsh), size=8)["b64"]) == b"/bin/sh\x00"
    puts = int(li["base"], 16) + int(li["symbols"]["puts"], 16)
    assert c.call("addr.resolve", expr="puts")["addr"] == hex(puts)
    assert c.call("libc.lookup", path=li["path"], names=["mprotect", "nope_xyz"])["offsets"]["nope_xyz"] is None


@need_ret2win
def test_gadget_search(bridge):
    c = bridge(RET2WIN).client()
    r = c.call("gadgets.search", path=RET2WIN, query="pop rdi")
    assert r["gadgets"][0] == {"addr": "0x4007e3", "text": "pop rdi ; ret"}
    assert all("ret" in g["text"] or "call" in g["text"] or "jmp" in g["text"] for g in c.call("gadgets.search", path=RET2WIN, query="")["gadgets"])
    assert c.call("gadgets.search", path=RET2WIN, query="pop rdi ; pop rax")["matches"] == 0
    assert c.call("bin.targets")["targets"][0]["path"] == RET2WIN


def test_watch_eval(bridge):
    b, c = stop_at(bridge, "calls", "add")
    r = {x["expr"]: x for x in c.call("watch.eval", exprs=["counter", "rsp", "a + b", "*(long*)$rsp", "no_such_thing"])["results"]}
    assert r["counter"]["dec"] == "7" and r["a + b"]["dec"] == "5"
    assert r["rsp"]["kind"] == "stack" and r["rsp"]["value"].startswith("0x7ff")
    assert r["no_such_thing"]["error"] and r["no_such_thing"]["value"] is None
