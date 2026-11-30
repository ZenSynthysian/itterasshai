"""Payload checker (what the program actually took from each send) and the ROP chain view."""

import time

from .test_bridge_exploit import script


ADDRS = (("shell", "&shell"), ("puts", "'puts@plt'"), ("main", "main"))


def started(bridge, binary="pwnme", before=()):
    b = bridge(binary)
    c = b.client()
    for cmd in before:
        b.gdb.cmd(cmd)
    b.addrs = {k: int(b.gdb.cmd(f"p/x (long){e}").split("=")[1].split()[0], 16) for k, e in ADDRS}
    b.gdb.send("pio run -b")
    deadline = time.time() + 20
    while time.time() < deadline and not c.call("payload.status")["armed"]:
        time.sleep(0.1)
    return b, c


def notes(c, since):
    time.sleep(0.5)  # the last input call's return is handled right after the script ends
    return [m["params"] for m in c.notes[since:] if m["method"] == "payload.note"]


def run(c, code):
    n = len(c.notes)
    done, _ = script(c, code)
    assert done["ok"], done
    return notes(c, n)


def test_cuts_are_reported_on_the_send_line(bridge):
    b, c = started(bridge)
    assert {s["fn"] for s in c.call("payload.status")["sites"]} >= {"fgets", "scanf", "read", "strcpy", "getchar"}
    got = run(c, 'x = 1\nsendlineafter(b"name: ", b"AB\\x00CD\\nEF" + p64(0x401196))\nrecvuntil(b"payload:")\n')
    cut = [n for n in got if n["kind"] == "cut" and n["fn"] == "fgets"]
    assert cut and cut[0]["line"] == 2 and cut[0]["severity"] == "warn" and cut[0]["offset"] == 5  # binary data: a warning
    assert "0x0a (newline)" in cut[0]["message"]
    copy = [n for n in got if n["fn"] == "strcpy"]
    assert copy and "copies only 2 bytes" in copy[0]["message"] and copy[0]["line"] == 2


def test_scanf_space_and_fgets_size(bridge):
    b, c = started(bridge)
    got = run(c, 'sendlineafter(b"name: ", b"A"*40)\nrecvuntil(b"payload:")\n')
    assert [(n["fn"], n["kind"]) for n in got][:1] == [("fgets", "size")] and "at most 31 bytes" in got[0]["message"]
    b, c = started(bridge)
    got = run(c, 'sendlineafter(b"name: ", b"me")\nsendlineafter(b"word: ", b"hello world")\nrecvuntil(b"payload:")\n')
    sc = [n for n in got if n["fn"] == "scanf"]
    assert sc and sc[0]["line"] == 2 and "0x20 (space)" in sc[0]["message"] and sc[0]["severity"] == "note"  # text: a note


def test_checker_does_not_change_what_the_program_does(bridge):
    """Its breakpoints never stop the program, and the script keeps waiting correctly meanwhile."""
    code = ('sendlineafter(b"name: ", b"me")\nsendlineafter(b"word: ", b"w")\nrecvuntil(b"payload:\\n")\n'
            'send(b"hi\\n")\nbye = recvuntil(b"bye\\n")\n')
    b, c = started(bridge)
    run(c, code)
    assert "b'bye\\n'" in b.gdb.cmd("pi print(bye)")
    assert c.call("payload.status")["consumed"] == len(b"me\nw\nhi\n")


def test_read_waiting_behind_stdio_buffer(bridge):
    b, c = started(bridge)
    n = len(c.notes)
    done, _ = script(c, 'send(b"me\\nw\\n" + b"P"*20)\nrecvuntil(b"bye", timeout=0.5)\n')
    b.gdb.send("interrupt")
    time.sleep(1.5)
    stuck = [x for x in notes(c, n) if x["kind"] == "stuck"]
    assert stuck and "20 bytes" in stuck[0]["message"] and stuck[0]["severity"] == "warn"


def test_rop_chain_decoded_and_followed(bridge):
    b, c = started(bridge, before=["break *vuln+47"])
    a = b.addrs
    n = len(c.notes)
    script(c, 'sendlineafter(b"name: ", b"me")\nsendlineafter(b"word: ", b"w")\nrecvuntil(b"payload:")\n'
              f'send(b"A"*40 + p64(0x4011aa) + p64({a["shell"]:#x}) + p64(0x4011fd) + p64({a["puts"]:#x}) + p64({a["main"]:#x}))\n')
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "rop" and x["params"]["data"], since=n, timeout=15)
    links = m["params"]["data"]["links"]
    assert [(l["kind"], l.get("text") or l.get("name")) for l in links] == [
        ("gadget", "pop rdi; ret"), ("ret", "ret"), ("function", "puts@plt"), ("function", "main")]
    assert links[0]["sets"][0]["reg"] == "rdi" and links[0]["sets"][0]["str"] == "/bin/sh"
    assert links[2]["args"][0]["sym"] == "shell" and links[3]["args"][0]["value"] is None  # puts clobbered rdi
    assert [l["state"] for l in links] == ["next", "later", "later", "later"]
    n = len(c.notes)
    b.gdb.cmd("si")
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "rop", since=n, timeout=15)
    assert [l["state"] for l in m["params"]["data"]["links"]][:2] == ["now", "next"]
    dec = c.call("rop.decode", addr="$rsp - 8")
    assert dec["links"] and dec["links"][0]["text"] == "pop rdi; ret", (dec, b.gdb.cmd("x/2gx $rsp-8"))
