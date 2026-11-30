"""Seccomp viewer: the filter is caught as it's installed (even before the first stop) and read as
a table, with argument-dependent rules and bypass hints."""

from .gdb_pty import is_slice


def test_filter_caught_and_analysed(bridge):
    b = bridge("sandbox")
    c = b.client()
    b.gdb.cmd("break step")
    b.gdb.cmd("run", timeout=60)  # no stop before the sandbox is installed
    c.wait_note(is_slice("vmmap"))
    r = c.call("seccomp.status")
    assert r["proc"] == {"mode": "filter", "filters": 1, "no_new_privs": True}
    assert len(r["caught"]) == 1
    f = r["caught"][0]
    assert f["via"] == "prctl" and f["insns"] == 13 and f["caller_sym"].startswith("sandbox") and f["default"] == "ALLOW"
    by = {x["name"]: x for x in f["table"]}
    assert by["execve"]["verdict"] == "KILL_PROCESS" and by["execveat"]["verdict"] == "KILL_PROCESS"
    assert by["mprotect"]["depends"] and set(by["mprotect"]["variants"]) == {"ALLOW", "ERRNO(1)"}
    assert by["read"]["verdict"] == "ALLOW" and not by["read"]["depends"]
    assert any("ORW" in h for h in f["hints"]) and any("x32" in h for h in f["hints"])
    assert not any("32-bit bypass" in h for h in f["hints"])  # the filter checks the architecture
    assert "KILL_PROCESS" in (f["disasm"] or "KILL_PROCESS")
    # The checker's breakpoints aren't the user's.
    assert all(x["location"] == "step" for x in c.call("bp.list"))


def test_no_filter(bridge):
    b = bridge("calls")
    c = b.client()
    b.gdb.cmd("break main")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    r = c.call("seccomp.status")
    assert r["proc"]["mode"] == "off" and r["caught"] == []
