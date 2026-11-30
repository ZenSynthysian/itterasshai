"""Whole-function disassembly, function list, step-into targets,
the Variables window (frame layout + globals), configurable near view, reverse execution."""

import os
import re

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


def names(fl, kind=None):
    return {f["name"] for f in fl["functions"] if kind is None or f["kind"] == kind}


def test_func_list_before_run_has_user_functions_and_plt(bridge):
    b = bridge("calls_nodbg")
    fl = b.client().call("func.list")
    assert {"add", "vuln", "main"} <= names(fl, "user")
    assert "strcpy@plt" in names(fl, "plt")
    assert "_start" in names(fl, "crt") and "_start" not in names(fl, "user")


def test_disasm_slice_carries_function_bounds_and_listing_is_whole_function(bridge):
    b, c = stop_at(bridge, "calls_nodbg", "vuln")
    _, m = c.wait_note(is_slice("disasm"))
    func = m["params"]["data"]["func"]
    assert func["name"] == "vuln"
    full = c.call("disasm.function", addr=func["start"])
    start, end = int(func["start"], 16), int(func["end"], 16)
    assert full["insns"][0]["addr"] == func["start"] and not full["truncated"]
    last = full["insns"][-1]
    assert int(last["addr"], 16) + last["size"] == end
    assert all(start <= int(i["addr"], 16) < end for i in full["insns"])
    kinds = {i["target_sym"]: i["call_kind"] for i in full["insns"] if i["is_call"]}
    assert kinds["strcpy@plt"] == "plt" and kinds["add"] == "user"
    # Another function by name works too (the UI's "click a call target").
    assert c.call("disasm.function", addr="add")["func"]["name"] == "add"


def test_stripped_code_has_no_bounds_and_falls_back_to_lines(bridge):
    b = bridge("calls_stripped")
    c = b.client()
    b.gdb.cmd("starti", timeout=60)
    c.wait_note(is_slice("vmmap"))
    entry = c.call("exec.start_plan")["entry"]
    r = c.call("disasm.function", addr=entry, lines=30)
    assert r["func"] is None and len(r["insns"]) == 30 and r["insns"][0]["addr"] == entry


def test_disasm_configure_changes_the_near_window(bridge):
    b, c = stop_at(bridge, "calls", "vuln")
    sid = c.call("state.snapshot")["stop_id"]
    c.call("disasm.configure", before=2, after=4)
    _, m = c.wait_note(lambda n: n["method"] == "state.update" and n["params"]["slice"] == "disasm" and n["params"]["data"]["window"] == [2, 4])
    d = m["params"]["data"]
    assert len(d["insns"]) <= 7 and d["insns"][d["current"]]["addr"] == d["pc"]
    assert m["params"]["stop_id"] == sid


def test_frame_with_debug_info_has_ranges_and_distance_to_saved_rip(bridge):
    b, c = stop_at(bridge, "calls", "calls.c:22")  # strcpy line in vuln
    f = c.call("frame.get")
    assert f["function"] == "vuln" and f["source"] == "debug info"
    v = {x["name"]: x for x in f["vars"]}
    assert {"buf", "canary_like", "p", "src"} <= set(v)
    assert v["buf"]["size"] == 40 and v["buf"]["type"] == "char [40]"
    assert int(v["buf"]["end"], 16) - int(v["buf"]["addr"], 16) == 40
    ret = int(f["saved_rip"], 16)
    assert v["buf"]["to_ret"] == ret - int(v["buf"]["addr"], 16) and v["buf"]["to_ret"] > 40
    assert v["src"]["kind"] == "arg" and v["buf"]["region"] == "stack"
    g = {x["name"]: x for x in f["globals"]["vars"]}
    assert g["counter"]["section"] == ".data" and g["counter"]["size"] == 4
    assert g["total"]["section"] == ".bss" and g["banner"]["size"] == 32
    assert {".data", ".bss"} <= {s["name"] for s in f["globals"]["sections"]}


def test_frame_without_debug_info_infers_slots_and_overflow(bridge):
    b, c = stop_at(bridge, "calls_nodbg", "*vuln+40")
    f = c.call("frame.get")
    assert f["source"] == "inferred from disassembly"
    v = {x["name"]: x for x in f["vars"]}
    buf = v["var_30"]  # char buf[40] at rbp-0x30
    assert buf["kind"] == "buffer" and buf["size"] == 40 and buf["to_ret"] == 0x38
    hint = next(h for h in f["overflows"] if h["fn"] == "strcpy")
    assert hint["var"] == "var_30" and hint["unbounded"] and hint["reaches_ret"]


@pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")
def test_ret2win_read_overflow_is_found(bridge):
    b, c = stop_at(bridge, RET2WIN, "*pwnme+92")
    f = c.call("frame.get")
    hint = next(h for h in f["overflows"] if h["fn"] == "read")
    assert (hint["var"], hint["var_size"], hint["len"], hint["to_ret"]) == ("var_20", 0x20, 0x38, 40)
    assert hint["overflow"] and hint["reaches_ret"]
    calls = [i for i in c.call("disasm.function", addr="main")["insns"] if i["is_call"]]
    assert {i["target_sym"]: i["call_kind"] for i in calls}["pwnme"] == "user"
    assert all(i["call_kind"] == "plt" for i in calls if i["target_sym"] != "pwnme")


def test_frame_slice_is_lazy(bridge):
    b, c = stop_at(bridge, "calls", "add")
    assert not any(n["method"] == "state.update" and n["params"]["slice"] == "frame" for n in c.notes)
    c.call("slices.want", slice="frame", on=True)
    _, m = c.wait_note(is_slice("frame"))
    assert m["params"]["data"]["function"] == "add"


def test_record_and_reverse_step(bridge):
    b, c = stop_at(bridge, "calls", "main")
    st = c.call("record.set", on=True)
    assert st["active"] and not st["replaying"]
    for _ in range(3):
        b.gdb.cmd("step")
    line = lambda: int(re.search(r"Line (\d+) of", b.gdb.cmd("info line *$pc")).group(1))
    before = line()
    out = b.gdb.cmd("reverse-step")
    assert line() < before, out
    _, m = c.wait_note(lambda n: n["method"] == "state.update" and n["params"]["slice"] == "record" and n["params"]["data"]["replaying"])
    assert m["params"]["data"]["insns"] > 0
    assert not c.call("record.set", on=False)["active"]


def test_bp_add_refuses_an_address_inside_an_instruction(bridge):
    from .gdb_pty import RpcError

    b, c = stop_at(bridge, "calls_nodbg", "vuln")
    insns = c.call("disasm.function", addr="vuln")["insns"]
    wide = next(i for i in insns if i["size"] >= 4)
    inside = hex(int(wide["addr"], 16) + 2)
    with pytest.raises(RpcError) as e:
        c.call("bp.add", location=f"*{inside}")
    assert wide["addr"] in str(e.value)
    assert c.call("bp.add", location=f"*{wide['addr']}")["number"] > 0
