"""Bridge basics: a websocket client gets the right $rip after a breakpoint, and the protocol works."""

import re

import pytest
from websockets.exceptions import InvalidStatus

from itterasshai.bridge import errors

from .gdb_pty import RpcClient, RpcError, is_slice, is_state


def console_pc(gdb) -> str:
    out = gdb.cmd("p/x $pc")
    return re.search(r"= (0x[0-9a-f]+)", out).group(1)


def test_hello_before_run(bridge):
    b = bridge("overflow")
    hello = b.client().call("session.hello")
    assert hello["protocol"] == 1
    assert hello["state"] == "none"
    assert hello["gdb"].startswith("17.")
    assert hello["pwndbg"]
    assert "regs" in hello["slices"]
    assert {"session.hello", "state.snapshot", "regs.get"} <= set(hello["methods"])


def test_rip_after_breakpoint(bridge):
    """A client sees the right $rip after a breakpoint."""
    b = bridge("overflow")
    c = b.client()
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    _, state = c.wait_note(is_state("stopped"))
    assert state["params"]["reason"]["kind"] == "breakpoint"
    _, upd = c.wait_note(is_slice("regs"))
    regs = {r["name"]: r["value"] for r in upd["params"]["data"]["regs"]}
    assert regs["rip"] == console_pc(b.gdb)
    assert state["params"]["pc"] == regs["rip"]
    assert upd["params"]["stop_id"] == state["params"]["stop_id"]


def test_step_marks_changed_registers(bridge):
    b = bridge("overflow")
    c = b.client()
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    i, first = c.wait_note(is_slice("regs"))
    sid = first["params"]["stop_id"]
    b.gdb.cmd("ni")
    _, second = c.wait_note(is_slice("regs", after_stop=sid), since=i + 1)
    data = second["params"]["data"]
    assert "rip" in data["changed"]
    assert second["params"]["stop_id"] == sid + 1
    rip_row = next(r for r in data["regs"] if r["name"] == "rip")
    assert rip_row["changed"] and "main+" in re.sub(r"\x1b\[[0-9;]*m", "", rip_row["chain"])


def test_running_program_gives_running_error_then_stops(bridge):
    b = bridge("sleeper")
    c = b.client()
    b.gdb.cmd("b sleeper.c:10")  # after the ~2 s loop
    b.gdb.send("run")  # foreground: the console is busy while the program runs
    c.wait_note(is_state("running"), timeout=30)
    with pytest.raises(RpcError) as e:
        c.call("regs.get")
    assert e.value.code == errors.RUNNING
    assert c.call("state.snapshot")["state"] == "running"  # served without GDB's main thread
    b.gdb.wait_prompt(60)
    c.wait_note(is_state("stopped"), timeout=30)
    assert {r["name"] for r in c.call("regs.get")} >= {"rip", "rsp"}


def test_no_process_error(bridge):
    b = bridge("overflow")
    with pytest.raises(RpcError) as e:
        b.client().call("regs.get")
    assert e.value.code == errors.NO_PROCESS


def test_exit_is_reported(bridge):
    b = bridge("sleeper")
    c = b.client()
    b.gdb.cmd("run", timeout=60)
    _, note = c.wait_note(is_state("exited"), timeout=30)
    assert note["params"]["exit_code"] == 0


def test_late_client_gets_snapshot(bridge):
    b = bridge("overflow")
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    early = b.client()
    early.wait_note(is_slice("regs"))
    late = b.client()  # connects after the stop: must not wait for the next one
    snap = late.call("state.snapshot")
    assert snap["state"] == "stopped" and snap["stop_id"] >= 1
    assert {r["name"]: r["value"] for r in snap["slices"]["regs"]["regs"]}["rip"] == console_pc(b.gdb)


def test_unknown_method_and_bad_params(bridge):
    c = bridge("overflow").client()
    with pytest.raises(RpcError) as e:
        c.call("nope.nothing")
    assert e.value.code == errors.METHOD_NOT_FOUND


def test_bad_token_is_rejected(bridge):
    b = bridge("overflow")
    with pytest.raises(InvalidStatus) as e:
        RpcClient(b.url(token="wrong"))
    assert e.value.response.status_code == 403


def test_foreign_origin_is_rejected(bridge):
    b = bridge("overflow")
    with pytest.raises(InvalidStatus) as e:
        RpcClient(b.url(), origin="http://evil.example")
    assert e.value.response.status_code == 403
    RpcClient(b.url(), origin="http://127.0.0.1:5173").close()  # the dev UI is fine


def test_console_context_is_quiet_and_can_be_restored(bridge):
    b = bridge("overflow")
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    quiet = b.gdb.cmd("ni")
    assert "REGISTERS" not in quiet
    b.gdb.cmd("itt context on")
    loud = b.gdb.cmd("ni")
    assert "REGISTERS" in loud
    status = b.gdb.cmd("itt status")
    assert "bridge   ws://127.0.0.1:" in status and "context  on" in status


def test_two_clients_both_get_updates(bridge):
    b = bridge("overflow")
    c1, c2 = b.client(), b.client()
    b.gdb.cmd("b main")
    b.gdb.cmd("run", timeout=60)
    _, u1 = c1.wait_note(is_slice("regs"))
    _, u2 = c2.wait_note(is_slice("regs"))
    assert u1["params"] == u2["params"]


CTF = __import__("os").path.expanduser("~/Documents/ctf")
SAMPLES = [  # the user's CTF binaries (read-only); skipped when absent
    ("ropemporium/ret2win/ret2win", "start"),
    ("csawctf2017quals/pilot/pilot", "entry"),  # stripped
    ("bostonkeyparty2016/simple-calc-5/simplecalc", "start"),  # static
    ("crackmes/pieismyfav/simple", "start"),  # PIE
]


@pytest.mark.parametrize("rel,how", SAMPLES, ids=[s[0].split("/")[-1] for s in SAMPLES])
def test_regs_slice_on_ctf_samples(bridge, rel, how):
    path = f"{CTF}/{rel}"
    if not __import__("os").path.exists(path):
        pytest.skip(f"{path} not present")
    b = bridge(path)
    c = b.client()
    b.gdb.cmd(how, timeout=60)
    _, upd = c.wait_note(is_slice("regs"))
    regs = {r["name"]: r["value"] for r in upd["params"]["data"]["regs"]}
    assert regs["rip"] == console_pc(b.gdb)
    assert not upd["params"]["slow"], upd["params"]["ms"]


def test_token_is_not_passed_to_the_program(bridge):
    """The debugged program (untrusted) must not inherit the bridge token."""
    b = bridge("overflow")
    b.gdb.cmd("start", timeout=60)
    for var in ("ITTERASSHAI_TOKEN", "ITTERASSHAI_INFO_FILE", "ITTERASSHAI_PORT"):
        out = b.gdb.cmd(f'p (char*)getenv("{var}")')
        assert "0x0" in out, out
    pid = int(re.search(r"process (\d+)", b.gdb.cmd("info inferiors")).group(1))
    environ = open(f"/proc/{pid}/environ", "rb").read()
    assert b"ITTERASSHAI" not in environ


def test_bridge_threads_do_not_take_gdbs_signals(bridge):
    """GDB learns about stops through SIGCHLD; a Python thread that can receive it makes GDB miss
    stops (the rare hang at program start). Every thread started in GDB's Python blocks them."""
    b = bridge("overflow")
    out = b.gdb.cmd("pi from itterasshai.bridge import threads; print('BLOCKED', threads.new_threads_block_signals())")
    assert "BLOCKED True" in out, out
    # And the bridge's own running threads have it blocked too (read from /proc).
    import os

    blocked = []
    for tid in os.listdir(f"/proc/{b.gdb.proc.pid}/task"):
        st = open(f"/proc/{b.gdb.proc.pid}/task/{tid}/status").read()
        name = open(f"/proc/{b.gdb.proc.pid}/task/{tid}/comm").read().strip()
        mask = int(next(l for l in st.splitlines() if l.startswith("SigBlk:")).split()[1], 16)
        blocked.append((name, bool(mask & (1 << (17 - 1)))))  # SIGCHLD = 17
    py_threads = [b for n, b in blocked if n.startswith(("itt-", "python")) or n in ("pwnio",)]
    assert py_threads and all(py_threads), blocked
