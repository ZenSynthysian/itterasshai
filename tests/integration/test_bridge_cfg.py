"""Control-flow graphs: basic blocks, edges, loops, no-return calls, stripped code, and the
taken/not-taken prediction at pc."""

from .gdb_pty import is_slice


def stop_at(bridge, binary, where, cmd="run"):
    b = bridge(binary)
    c = b.client()
    if where:
        b.gdb.cmd(f"break {where}")
    b.gdb.cmd(cmd, timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def check_shape(g):
    ids = {bl["id"] for bl in g["blocks"]}
    assert g["entry"] in ids
    assert all(e["from"] in ids and e["to"] in ids for e in g["edges"])
    for bl in g["blocks"]:
        kinds = sorted(e["kind"] for e in g["edges"] if e["from"] == bl["id"])
        if bl["kind"] == "jcc":
            assert kinds == ["false", "true"], (bl["start"], kinds)
        elif bl["kind"] in ("end", "noreturn"):
            assert kinds == []
    return ids


def test_loops_and_branches(bridge):
    b, c = stop_at(bridge, "lists", "main")
    g = c.call("cfg.function", addr="main", timeout=30)
    check_shape(g)
    assert g["func"]["name"] == "main" and len(g["blocks"]) >= 12
    assert sum(e["back"] for e in g["edges"]) == 3  # main's three loops
    ins = c.call("cfg.function", addr="insert", timeout=30)
    check_shape(ins)
    assert len(ins["blocks"]) == 7 and any(bl["kind"] == "end" for bl in ins["blocks"])  # one ret


def test_noreturn_call_ends_a_block(bridge):
    b, c = stop_at(bridge, "calls_hardened", "vuln")
    g = c.call("cfg.function", addr="vuln", timeout=30)
    check_shape(g)
    nr = [bl for bl in g["blocks"] if bl["kind"] == "noreturn"]
    assert nr and nr[0]["insns"][-1]["target_sym"].startswith("__stack_chk_fail")


def test_stripped_code_by_recursive_descent(bridge):
    b, c = stop_at(bridge, "lists_stripped", None, cmd="starti")
    entry = c.call("exec.start_plan")["entry"]
    g = c.call("cfg.function", addr=entry, timeout=30)
    check_shape(g)
    assert g["func"]["from"] == "descent" and g["entry"] == entry
    assert g["blocks"][0]["insns"][0]["addr"] == entry


def test_taken_prediction_at_pc(bridge):
    b, c = stop_at(bridge, "lists", "main")
    for _ in range(30):  # step to the loop's conditional jump
        b.gdb.cmd("nexti", timeout=30)
        _, m = c.wait_note(is_slice("disasm"), since=len(c.notes) - 1 if c.notes else 0)
        d = c.call("disasm.get", before=0, after=0)
        cur = d["insns"][d["current"]]
        if cur["is_jump"] and cur["mnemonic"] != "jmp":
            assert cur["taken"] in (True, False)
            return
    raise AssertionError("never reached a conditional jump")
