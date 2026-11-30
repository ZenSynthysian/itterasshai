"""Heap map (safe-linking undone, problems, history) and breakpoints restored in a new session."""

from .gdb_pty import is_slice


def heapmap(c, since):
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "heapmap", since=since, timeout=15)
    return m["params"]["data"]


def test_heap_map_follows_scenarios(bridge):
    b = bridge("heapfun")
    c = b.client()
    b.gdb.cmd("break step")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    c.call("slices.want", slice="heapmap", on=True)
    d = heapmap(c, 0)
    assert d["safe_linking"] and not d["problems"] and [x["status"] for x in d["chunks"][:3]] == ["used"] * 3

    def cont():
        n = len(c.notes)
        b.gdb.cmd("continue", timeout=30)
        return heapmap(c, n)

    d = cont()  # freed a, b: tcache b -> a, next pointers mangled
    ch = {x["addr"]: x for x in d["chunks"]}
    a, bb = ch["0x405000"], ch["0x405030"]
    assert bb["mangled"] and bb["fd"] == "0x405010" and bb["next"] == "0x405000" and bb["fd_raw"] == hex(0x405010 ^ 0x405)
    assert a["mangled"] and a["fd"] == "0x0" and "next" not in a  # mangled NULL ends the list
    assert [e["kind"] for e in d["history"][0]["events"] if e["chunk"] in ("0x405000", "0x405030")] == ["free", "free"]
    d = cont()  # malloc took b back
    assert any(e["kind"] == "malloc" and e["chunk"] == "0x405030" and e["from"] == "tcache" for e in d["history"][0]["events"])
    d = cont()  # c freed and its next poisoned (misaligned)
    kinds = {p["kind"] for p in d["problems"]}
    assert {"misaligned next", "broken chain"} <= kinds
    assert any(e["kind"] == "lost" and e["chunk"] == "0x405000" for e in d["history"][0]["events"])


def test_breakpoints_restore_once_per_gdb(bridge):
    b = bridge("calls")
    c = b.client()
    b.gdb.cmd("starti", timeout=60)
    b.gdb.cmd("break *vuln+4")
    b.gdb.cmd("break main")
    b.gdb.cmd("disable 2")
    saved = c.call("bp.saveable")
    assert saved[0]["location"] == "*vuln+4" and saved[1] == {"location": "main", "enabled": False, "condition": None}
    b.gdb.cmd("delete")
    r = c.call("bp.restore", breakpoints=saved + [{"location": "no_such_fn", "enabled": True}])
    assert r["restored"] == 3 or (r["restored"] == 2 and r["failed"])  # an unknown name may become pending
    bps = c.call("bp.list")
    assert ("main", False) in [(x["location"], x["enabled"]) for x in bps]
    b.gdb.cmd("delete")
    assert c.call("bp.restore", breakpoints=saved)["restored"] == 0  # once per GDB
    assert c.call("bp.list") == []
