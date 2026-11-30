"""M3 bridge: disasm/stack/backtrace/vmmap slices, memory/registers/breakpoints RPCs, heap, pausing."""

import base64
import re
import time

import pytest

from itterasshai.bridge import errors

from .gdb_pty import RpcError, is_slice, is_state


def stopped_at_main(bridge, binary="overflow"):
    b = bridge(binary)
    c = b.client()
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))  # last of the eager slices
    return b, c


def slice_data(c, name, after=0):
    _, m = c.wait_note(is_slice(name, after))
    return m["params"]["data"]


def pc_of(b):
    return re.search(r"= (0x[0-9a-f]+)", b.gdb.cmd("p/x $pc")).group(1)


def test_disasm_slice_marks_current_instruction(bridge):
    b, c = stopped_at_main(bridge)
    d = slice_data(c, "disasm")
    cur = d["insns"][d["current"]]
    assert cur["addr"] == d["pc"] == pc_of(b)
    assert cur["sym"].startswith("main")
    assert d["source"]["file"].endswith("overflow.c") and d["source"]["line"] > 0
    assert any(i["is_call"] for i in d["insns"])
    more = c.call("disasm.get", before=20, after=60)
    assert len(more["insns"]) > len(d["insns"])


def test_stack_slice_labels_sp_and_resolves_pointers(bridge):
    b, c = stopped_at_main(bridge)
    s = slice_data(c, "stack")
    assert s["rows"][0]["addr"] == s["sp"] and "rsp" in s["rows"][0]["labels"]
    assert len(s["rows"]) == 24
    assert any(r["kind"] == "code" and r["sym"] for r in s["rows"])  # saved return address
    t = c.call("telescope", addr="$rsp+8", count=4)
    assert t["rows"][0]["addr"] == s["rows"][1]["addr"]


def test_backtrace_and_vmmap(bridge):
    b, c = stopped_at_main(bridge)
    frames = slice_data(c, "backtrace")["frames"]
    assert frames[0]["sym"].startswith("main") and frames[0]["selected"]
    pages = slice_data(c, "vmmap")["pages"]
    kinds = {p["kind"] for p in pages}
    assert {"code", "data", "stack"} <= kinds
    assert any(p["objfile"].endswith("overflow") and "x" in p["perm"] for p in pages)


def test_breakpoint_changes_are_pushed_including_console_ones(bridge):
    b, c = stopped_at_main(bridge)
    i = len(c.notes)
    b.gdb.cmd("b *main+40")
    _, n = c.wait_note(lambda m: m["method"] == "bp.changed" and len(m["params"]["breakpoints"]) == 2, since=i)
    added = c.call("bp.toggle_at", addr="main+50")
    assert "added" in added
    assert c.call("bp.toggle_at", addr="main+50") == {"removed": added["added"]}
    num = c.call("bp.add", location="gets")["number"]
    assert c.call("bp.toggle", number=num)["enabled"] is False
    c.call("bp.remove", number=num)
    assert len(c.call("bp.list")) == 2


def test_memory_read_write_and_resolve(bridge):
    b, c = stopped_at_main(bridge)
    main = c.call("addr.resolve", expr="main")
    assert main["kind"] == "code" and main["sym"] == "main" and "x" in main["perm"]
    with pytest.raises(RpcError) as e:
        c.call("addr.resolve", expr="no_such_symbol_here")
    assert e.value.code == errors.GDB_ERROR
    m = c.call("mem.read", addr="$rsp", size=16)
    assert len(base64.b64decode(m["b64"])) == 16 and m["region"]["kind"] == "stack"
    sid = c.call("state.snapshot")["stop_id"]
    c.call("mem.write", addr="$rsp", b64=base64.b64encode(b"AAAAAAAA").decode())
    s = slice_data(c, "stack", after=sid)
    assert s["rows"][0]["value"] == "0x4141414141414141" and s["rows"][0]["changed"]
    with pytest.raises(RpcError):
        c.call("mem.read", addr="0", size=8)


def test_register_write_refreshes_regs(bridge):
    b, c = stopped_at_main(bridge)
    sid = c.call("state.snapshot")["stop_id"]
    assert c.call("reg.write", name="rax", value="0x1337")["value"] == "0x1337"
    regs = slice_data(c, "regs", after=sid)
    assert {r["name"]: r["value"] for r in regs["regs"]}["rax"] == "0x1337"
    assert "rax" in regs["changed"]


def test_heap_is_lazy_and_uses_bulk_walk(bridge):
    b = bridge("heap")
    c = b.client()
    b.gdb.cmd("b checkpoint")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    assert "heap" not in c.call("state.snapshot")["slices"]  # nobody asked for it
    c.call("slices.want", slice="heap", on=True)
    h = slice_data(c, "heap")
    assert h["state"] == "ok"
    tc = {row["size"]: row for row in h["bins"]["tcache"]}["0x20"]
    assert tc["count"] == 2
    status = {ch["addr"]: ch["status"] for ch in h["chunks"]}
    assert all(status[a] == "tcache" for a in tc["chunks"])
    assert h["chunks"][-1]["status"] == "top"
    assert any(s == "used" for s in status.values())


def test_heap_before_first_malloc(bridge):
    b = bridge("heap")
    c = b.client()
    b.gdb.cmd("starti", timeout=60)
    c.call("slices.want", slice="heap", on=True)
    assert slice_data(c, "heap")["state"] == "uninitialized"


def test_pause_foreground_run_with_ctrl_c(bridge):
    b = bridge("sleeper")
    c = b.client()
    b.gdb.send("run")
    c.wait_note(is_state("running"), timeout=30)
    time.sleep(0.3)
    b.gdb.send("\x03")
    b.gdb.wait_prompt(20)
    _, st = c.wait_note(is_state("stopped"), timeout=20)
    assert st["params"]["reason"] == {"kind": "signal", "signal": "SIGINT"}


def test_pause_background_pio_run_with_interrupt(bridge):
    b = bridge("sleeper")
    c = b.client()
    b.gdb.cmd("pio run -b", timeout=60)
    c.wait_note(is_state("running"), timeout=30)
    assert c.call("exec.interrupt")["ok"] is True
    _, st = c.wait_note(is_state("stopped"), timeout=20)
    assert st["params"]["state"] == "stopped"
    assert {r["name"] for r in c.call("regs.get")} >= {"rip"}


def test_cmd_run_returns_colored_output(bridge):
    b, c = stopped_at_main(bridge)
    out = c.call("cmd.run", command="vmmap")["output"]
    assert "\x1b[" in out and "[stack]" in out


def test_disasm_window_stays_put_while_stepping(bridge):
    """The marker-slide animation needs a stable window: same first address, current index +1."""
    b, c = stopped_at_main(bridge)
    first = slice_data(c, "disasm")
    sid = c.call("state.snapshot")["stop_id"]
    b.gdb.cmd("ni")
    second = slice_data(c, "disasm", after=sid)
    assert second["anchored"] is True
    assert second["insns"][0]["addr"] == first["insns"][0]["addr"]
    assert second["current"] == first["current"] + 1


def test_temporary_breakpoint_disappears_after_hit(bridge):
    b = bridge("overflow")
    c = b.client()
    b.gdb.cmd("tbreak main")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("regs"))
    _, last = c.wait_note(lambda m: m["method"] == "bp.changed" and m["params"]["breakpoints"] == [])
    assert c.call("bp.list") == []


def test_registers_match_pwndbg_context_set(bridge):
    b, c = stopped_at_main(bridge)
    names = [r["name"] for r in slice_data(c, "regs")["regs"]]
    assert names[:3] == ["rax", "rbx", "rcx"] and "rip" in names and "eflags" in names
    assert not {"cs", "cr0", "fs_base"} & set(names)
    hello = c.call("session.hello")
    assert hello["arch"]["name"] == "i386:x86-64" and hello["file"].endswith("overflow")


def test_bare_register_names_resolve(bridge):
    b, c = stopped_at_main(bridge)
    sp = int(c.call("addr.resolve", expr="$rsp")["addr"], 16)
    assert int(c.call("addr.resolve", expr="rsp+0x40")["addr"], 16) == sp + 0x40
    assert c.call("mem.read", addr="rsp+8", size=8)["addr"] == hex(sp + 8)
    assert c.call("addr.resolve", expr="main")["sym"] == "main"  # symbols still win


def test_lazy_slice_stops_when_its_client_disconnects(bridge):
    """A reloaded/closed page never sends `slices.want off`; the bridge must notice the disconnect."""
    b = bridge("heap")
    watcher = b.client()
    b.gdb.cmd("b checkpoint")
    b.gdb.cmd("run", timeout=60)
    watcher.wait_note(is_slice("vmmap"))
    assert watcher.call("slices.want", slice="heap", on=True)["wanted"] == 1
    assert watcher.call("slices.want", slice="heap", on=True)["wanted"] == 1  # idempotent
    other = b.client()
    watcher.close()  # like a page reload
    time.sleep(0.5)
    sid = other.call("state.snapshot")["stop_id"]
    b.gdb.cmd("ni")
    other.wait_note(is_slice("vmmap", after_stop=sid))
    assert not any(m["method"] == "state.update" and m["params"]["slice"] == "heap" and m["params"]["stop_id"] > sid
                   for m in other.notes)
    assert "heap" not in other.call("state.snapshot")["slices"]
