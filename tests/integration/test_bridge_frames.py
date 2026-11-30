"""Variables of other functions: caller frames (live, their own registers) and any function by
name (live if on the stack, otherwise its static layout from debug info or the disassembly)."""

import os

import pytest

from .gdb_pty import is_slice

RET2WIN = os.path.expanduser("~/Documents/ctf/ropemporium/ret2win/ret2win")


def stop_at(bridge, binary, where):
    b = bridge(binary)
    c = b.client()
    b.gdb.cmd(f"break {where}")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def test_caller_frame_with_debug_info(bridge):
    b, c = stop_at(bridge, "calls", "add")
    f0 = c.call("frame.get", level=0)
    f1 = c.call("frame.get", level=1)
    assert (f0["function"], f1["function"]) == ("add", "main") and f1["kind"] == "live" and f1["level"] == 1
    assert {v["name"] for v in f1["vars"]} >= {"r", "argc", "argv"}
    assert f1["rbp"] != f0["rbp"]  # the caller's own (unwound) rbp
    out = b.gdb.cmd("frame")  # the user's selected frame is left alone
    assert "#0" in out and "add" in out


def test_static_layout_of_a_function_not_running(bridge):
    b, c = stop_at(bridge, "calls", "add")
    v = c.call("frame.get", func="vuln")
    assert v["kind"] == "static" and v["source"].startswith("debug info")
    buf = next(x for x in v["vars"] if x["name"] == "buf")
    assert (buf["off"], buf["size"], buf["to_ret"], buf["type"]) == (-0x30, 40, 0x38, "char [40]")
    live = c.call("frame.get", func="main")  # on the stack: live instead
    assert live["kind"] == "live" and live["level"] == 1


def test_static_layout_without_debug_info_finds_the_overflow_early(bridge):
    if not os.path.exists(RET2WIN):
        pytest.skip("ropemporium ret2win sample not present")
    b, c = stop_at(bridge, RET2WIN, "main")
    v = c.call("frame.get", func="pwnme")  # not reached yet
    assert v["kind"] == "static"
    h = next(x for x in v["overflows"] if x["fn"] == "read")
    assert (h["var"], h["len"], h["to_ret"], h["reaches_ret"]) == ("var_20", 0x38, 40, True)


def test_window_target_follows_and_falls_back(bridge):
    b, c = stop_at(bridge, "calls", "add")
    c.call("slices.want", slice="frame", on=True)
    n = len(c.notes)
    c.call("frame.target", level=1)
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "frame" and x["params"]["data"]["level"] == 1, since=n)
    assert m["params"]["data"]["function"] == "main"
    n = len(c.notes)
    c.call("frame.target", func="vuln")
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "frame" and x["params"]["data"]["kind"] == "static", since=n)
    assert m["params"]["data"]["function"] == "vuln"


def test_where_each_variable_is_used(bridge):
    b, c = stop_at(bridge, "calls", "add")
    f = c.call("frame.get", level=0)
    uses = {v["name"]: v["uses"] for v in f["vars"]}
    assert [(u["access"], u["line"]) for u in uses["sum"]] == [("write", 13), ("read", 14), ("read", 15)]
    assert uses["sum"][0]["text"] == "int sum = a + b;"
    g = f["global_uses"]
    counter = next(k for k, us in g.items() if any("add" in (u["sym"] or "") for u in us))
    assert [u["access"] for u in g[counter]] == ["read", "write"]  # counter += sum
    v = c.call("frame.get", func="vuln")  # static layout has them too
    buf = next(x for x in v["vars"] if x["name"] == "buf")
    assert buf["uses"][0]["access"] == "addr" and buf["uses"][0]["line"] == 22  # strcpy(buf, src)


def test_uses_without_debug_info(bridge):
    if not os.path.exists(RET2WIN):
        pytest.skip("ropemporium ret2win sample not present")
    b, c = stop_at(bridge, RET2WIN, "main")
    v = c.call("frame.get", func="pwnme")
    buf = next(x for x in v["vars"] if x["name"] == "var_20")
    assert [u["sym"] for u in buf["uses"]] == ["pwnme+8", "pwnme+75"]  # memset(buf…), read(…, buf, …)
    assert all(u["access"] == "addr" for u in buf["uses"])
