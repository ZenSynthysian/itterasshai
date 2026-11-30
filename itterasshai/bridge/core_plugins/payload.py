"""Payload checker: did the program get what your script sent?

The classic silent failure: the payload has a 0x0a and the input is fgets, or a space and it's
scanf("%s"), or a 0x00 and it's later strcpy'd: the program takes less than you sent, and the
exploit dies somewhere confusing. Here:

- Every call to an input function in the binary's own code gets two internal breakpoints that
  never stop the program: one at the call (arguments) and one right after it (result).
- The script's send/sendline/sendafter/sendlineafter are recorded as one stream, with the
  script line of each send.
- When an input call returns, what it consumed is simulated from that stream with the
  function's rules (fgets: up to and including \n, or size-1; gets: up to \n; scanf %Ns: skip
  whitespace, then non-whitespace; read: its return value) and checked against the buffer. A
  stop *inside* one send (not at its own trailing newline) is reported on that send's line.
- strcpy/strcat/sprintf/strdup with a source holding received data: a 0x00 inside it is reported.
- stdio reads ahead: bytes that fgets/scanf buffered are invisible to a later read(). When read()
  gets bytes from further along the stream, the skipped ones are reported.
"""

from __future__ import annotations

import re

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.registry import rpc

INPUTS = {"gets", "fgets", "read", "scanf", "getline", "fread", "getchar", "getc", "fgetc", "_IO_getc"}
COPIES = {"strcpy", "strcat", "stpcpy", "sprintf", "strdup"}
WS = b" \t\n\v\f\r"

STATE: dict = {
    "pid": None, "armed_for": None, "bps": [], "sites": [],
    "stream": bytearray(), "segments": [], "cursor": 0, "pending": {},  # return site -> call info
    "received": [],  # [{addr, data, seg}] recent input buffers
    "notes": [], "line": None, "trace": [],
}


def _trace(*what) -> None:
    STATE["trace"].append(" ".join(str(w) for w in what))
    del STATE["trace"][:-60]


def _mem(addr: int, n: int) -> bytes:
    """Read memory from inside a breakpoint callback (the bridge's own reader wants a full stop)."""
    return bytes(gdb.selected_inferior().read_memory(addr, n))


def _base_name(sym: str | None) -> str:
    """`__isoc23_scanf@plt` → `scanf`, `__fgets_chk` → `fgets`."""
    n = (sym or "").split("@")[0].split("+")[0]
    n = re.sub(r"^__isoc\d+_", "", n)
    return re.sub(r"^__(\w+)_chk$", r"\1", n)


def _args(n: int) -> list[int]:
    """Integer/pointer arguments at a call instruction (before the call)."""
    if api.ptrsize() == 8:
        regs = ("rdi", "rsi", "rdx", "rcx")[:n]
        return [int(gdb.parse_and_eval(f"$" + r)) & api.ptrmask() for r in regs]
    sp = int(gdb.parse_and_eval("$esp")) & 0xFFFFFFFF
    return [int.from_bytes(_mem(sp + 4 * i, 4), "little") for i in range(n)]


def _ret() -> int:
    return int(gdb.parse_and_eval("$rax" if api.ptrsize() == 8 else "$eax")) & api.ptrmask()


def _cstr(addr: int, limit: int = 256) -> bytes:
    try:
        return _mem(addr, limit).split(b"\0", 1)[0]
    except Exception:  # noqa: BLE001
        return b""


class _SiteBp(gdb.Breakpoint):
    """Records and continues: never stops the program."""

    def __init__(self, addr: int, kind: str, site: dict):
        super().__init__(f"*{addr:#x}", internal=True)
        self.silent = True
        self.kind, self.site = kind, site

    def stop(self) -> bool:  # noqa: D102
        _trace(self.kind, self.site["fn"], hex(self.site["call"]))
        try:
            if self.kind == "call":
                _on_call(self.site)
            else:
                _on_return(self.site)
        except Exception as e:  # noqa: BLE001 - never break the program over a checker problem
            _trace("error", type(e).__name__, e)
            gdb.write(f"[payload check] {type(e).__name__}: {e}\n")
        return False


# ---------------------------------------------------------------- sites


_SITE_CACHE: dict = {}  # (path, mtime) -> sites with addresses relative to the load base


def find_sites() -> list[dict]:
    """Calls to input/copy functions in the main binary's own functions (cached per binary)."""
    import os

    path = api.progfile()
    base = api.load_base() or 0
    try:
        key = (path, os.path.getmtime(path)) if path else None
    except OSError:
        key = None
    if key and key in _SITE_CACHE:
        return [{**s, "call": s["call"] + base, "ret": s["ret"] + base} for s in _SITE_CACHE[key]]
    sites = _scan_sites()
    if key:
        _SITE_CACHE[key] = [{**s, "call": s["call"] - base, "ret": s["ret"] - base} for s in sites]
    return sites


def _scan_sites() -> list[dict]:
    """From the ELF symbol table (no GDB commands: this runs right after a stop)."""
    sites = []
    base = api.load_base() or 0
    for r in api._elf_tables()["funcs"]:
        if not r.get("size"):
            continue
        f = {"name": r["name"], "size": r["size"]}
        start = r["start"] + base
        try:
            insns = api.function_listing(start, start + f["size"], cap=3000)
        except Exception:  # noqa: BLE001
            continue
        for i, ins in enumerate(insns):
            if not ins.get("is_call"):
                continue
            name = _base_name(ins.get("target_sym"))
            if name not in INPUTS and name not in COPIES:
                continue
            nxt = int(ins["addr"], 16) + ins["size"]
            sites.append({"fn": name, "raw": ins.get("target_sym"),
                          "call": int(ins["addr"], 16), "ret": nxt, "where": ins.get("sym") or ins["addr"], "func": f["name"]})
    return sites


def arm() -> dict:
    """Breakpoints on every site (once per process). Cheap: input calls are rare."""
    pid = api.pid()
    if pid != STATE["pid"]:
        reset(pid)
    if STATE["armed_for"] == pid and STATE["bps"]:
        return {"sites": len(STATE["sites"])}
    disarm()
    STATE["sites"] = find_sites()
    for s in STATE["sites"]:
        STATE["bps"].append(_SiteBp(s["call"], "call", s))
        if s["fn"] in INPUTS:
            STATE["bps"].append(_SiteBp(s["ret"], "ret", s))
    STATE["armed_for"] = pid
    STATE["armed_file"] = gdb.current_progspace().filename
    return {"sites": len(STATE["sites"])}


def _on_stop(ev) -> None:
    """First stop of each process (pio stops at the entry point): arm, while stopped. Later
    stops: is a read() waiting for bytes that stdio already swallowed?"""
    try:
        pid = api.pid()
        if pid and STATE["armed_for"] != pid and ENABLED["on"]:
            arm()  # fast (cached per binary, symbol table only, no GDB commands)
        elif pid and STATE["pid"] == pid:
            _check_stuck()
    except Exception as e:  # noqa: BLE001
        gdb.write(f"[payload check] {e}\n")


def stdio_buffered() -> bytes | None:
    """What stdin's stdio buffer holds that nobody has read yet (_IO_read_ptr.._IO_read_end)."""
    w = api.ptrsize()
    try:
        fp = int(gdb.parse_and_eval("*(void **)&stdin")) & api.ptrmask()
        ptr = int.from_bytes(_mem(fp + 2 * w if w == 4 else fp + 8, w), "little")  # _IO_read_ptr
        end = int.from_bytes(_mem(fp + (2 * w if w == 4 else 8) + w, w), "little")  # _IO_read_end
    except (gdb.error, gdb.MemoryError, RuntimeError):
        return None
    if not ptr or end < ptr or end - ptr > 1 << 20:
        return None
    return _mem(ptr, end - ptr) if end > ptr else b""


def _check_stuck() -> None:
    reads = [(r, c) for r, c in STATE["pending"].items() if "fd" in c and c.get("fd") == 0]
    if not reads or STATE["cursor"] >= len(STATE["stream"]):
        return
    held = stdio_buffered()
    if not held:
        return
    rest = bytes(STATE["stream"][STATE["cursor"]:])
    at = rest.find(held[: min(16, len(held))])
    if at < 0:
        return
    key = ("stuck", STATE["cursor"], len(held))
    if key in STATE.setdefault("said", set()):
        return
    STATE["said"].add(key)
    site = next((x for x in STATE["sites"] if x["ret"] == reads[0][0]), {"fn": "read", "where": "?"})
    _note("warn", _seg_at(STATE["cursor"] + at), site,
          f"read() is waiting, but {len(held)} bytes you sent are sitting in stdin's stdio buffer: an earlier "
          "fgets/scanf/getchar read them ahead, and read() only sees what's still in the terminal. Send that "
          "input only after the program asks for it (recvuntil its prompt first), or the program needs "
          "setvbuf(stdin, NULL, _IONBF, 0)", kind="stuck", held=len(held))


ENABLED = {"on": True}
gdb.events.stop.connect(_on_stop)


def _on_gone(*_) -> None:
    """The process exited, or exec'd another program (an exploit's system("/bin/sh")): our
    breakpoints point at addresses that may not exist any more, and GDB refuses to resume when it
    can't insert one. Remove them; the next process arms again."""
    if STATE["bps"]:
        disarm()
        STATE["armed_for"] = None


def _on_objfile(ev) -> None:
    try:
        prog = gdb.current_progspace().filename
    except Exception:  # noqa: BLE001
        prog = None
    if STATE["bps"] and STATE.get("armed_file") and prog != STATE["armed_file"]:
        _on_gone()


gdb.events.exited.connect(_on_gone)
gdb.events.new_objfile.connect(_on_objfile)


def disarm() -> None:
    for b in STATE["bps"]:
        try:
            b.delete()
        except (gdb.error, RuntimeError):
            pass
    STATE["bps"] = []


def reset(pid) -> None:
    STATE.update(pid=pid, stream=bytearray(), segments=[], cursor=0, pending={}, received=[], notes=[], said=set())


# ---------------------------------------------------------------- the script's sends


def _to_bytes(x) -> bytes:
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    if isinstance(x, str):
        try:
            return x.encode("latin-1")
        except UnicodeEncodeError:
            return x.encode("utf-8")
    if isinstance(x, int):
        return str(x).encode()
    return b""


def record_send(data: bytes, line_end: bool) -> None:
    pid = api.pid()
    if pid != STATE["pid"]:
        reset(pid)
    start = len(STATE["stream"])
    _trace("sent", data[:24], "pid", pid)
    STATE["stream"] += data
    STATE["segments"].append({"start": start, "end": len(STATE["stream"]), "line": STATE["line"], "nl": line_end})


def wrap(ns: dict):
    """Record sends made by the script (pwnio's functions underneath). Returns an undo."""
    saved = {k: ns.get(k) for k in ("send", "sendline", "sendafter", "sendlineafter")}
    if not callable(saved["send"]):
        return lambda: None
    if api.inferior_state() == "stopped" and STATE["armed_for"] != api.pid():
        try:
            arm()
        except Exception as e:  # noqa: BLE001
            gdb.write(f"[payload check] off: {e}\n")

    depth = [0]  # pwnio's sendlineafter calls sendline from the same namespace: record the outer call only

    def mk(name, orig):
        def send_(*a, **kw):
            if depth[0]:
                return orig(*a, **kw)
            if name in ("send", "sendline"):
                data = _to_bytes(a[0] if a else kw.get("data", b""))
            else:
                data = _to_bytes(a[1] if len(a) > 1 else kw.get("data", b""))
            nl = name in ("sendline", "sendlineafter")
            record_send(data + (b"\n" if nl else b""), nl)
            depth[0] += 1
            try:
                return orig(*a, **kw)
            finally:
                depth[0] -= 1
        send_.__doc__, send_.__name__ = orig.__doc__, orig.__name__
        send_.__wrapped__ = orig
        return send_

    for k, f in saved.items():
        if callable(f):
            ns[k] = mk(k, f)

    def undo():
        for k, f in saved.items():
            if f is not None:
                ns[k] = f
    return undo


# ---------------------------------------------------------------- simulation


def _seg_at(off: int) -> dict | None:
    for s in STATE["segments"]:
        if s["start"] <= off < s["end"]:
            return s
    return None


def _note(severity: str, seg: dict | None, site: dict, msg: str, **extra) -> None:
    n = {"severity": severity, "line": seg["line"] if seg else None, "fn": site["fn"], "where": site["where"],
         "message": msg, "stop": api.inferior_state() == "stopped" and None, **extra}
    n.pop("stop")
    STATE["notes"].append(n)
    del STATE["notes"][:-50]
    events.broadcast("payload.note", n)


def _show(b: int) -> str:
    return {0x0A: "0x0a (newline)", 0x00: "0x00", 0x20: "0x20 (space)", 0x09: "0x09 (tab)", 0x0D: "0x0d"}.get(b, f"{b:#04x}")


def _on_call(site: dict) -> None:
    fn = site["fn"]
    if fn in ("gets",):
        a = _args(1)
        STATE["pending"][site["ret"]] = {"buf": a[0], "size": None}
    elif fn == "fgets":
        a = _args(2)
        STATE["pending"][site["ret"]] = {"buf": a[0], "size": a[1]}
    elif fn == "read":
        a = _args(3)
        STATE["pending"][site["ret"]] = {"buf": a[1], "size": a[2], "fd": a[0]}
    elif fn == "fread":
        a = _args(3)
        STATE["pending"][site["ret"]] = {"buf": a[0], "size": a[1] * a[2]}
    elif fn == "getline":
        a = _args(1)
        STATE["pending"][site["ret"]] = {"bufp": a[0], "size": None}
    elif fn == "scanf":
        a = _args(2)
        fmt = _cstr(a[0], 64)
        m = re.fullmatch(rb"\s*%(\d*)s\s*", fmt)
        STATE["pending"][site["ret"]] = {"buf": a[1], "size": int(m.group(1)) if m and m.group(1) else None, "fmt": fmt, "simple": bool(m)}
    elif fn in ("getchar", "getc", "fgetc", "_IO_getc"):
        STATE["pending"][site["ret"]] = {"buf": None, "size": 1, "char": True}
    elif fn in ("strcpy", "strcat", "stpcpy", "strdup", "sprintf"):
        src_i = 0 if fn == "strdup" else 1
        a = _args(3)
        src = a[src_i]
        if fn == "sprintf":  # sprintf(dst, "%s", src): only the simple form
            fmt = _cstr(a[1], 16)
            if fmt != b"%s":
                return
            src = a[2]
        _check_copy(site, src)


def _check_copy(site: dict, src: int) -> None:
    for r in reversed(STATE["received"]):
        if r["addr"] <= src < r["addr"] + max(1, len(r["data"])):
            data = r["data"][src - r["addr"]:]
            z = data.find(b"\0")
            if 0 <= z < len(data) - 1 and data[z + 1:].strip(b"\0\n"):
                _note("warn", r["seg"], site, f"{site['fn']} copies only {z} bytes: your payload has {_show(0)} at offset "
                      f"{z + (src - r['addr'])}, the {len(data) - z - 1} bytes after it are dropped", offset=z, kind="cut")
            return


def _consume(fn: str, data: bytes, size: int | None) -> tuple[int, int, str | None]:
    """(bytes consumed from the stream, bytes stored, why it stopped) by fn's rules."""
    if fn == "fgets":
        cap = (size or 1) - 1
        for i in range(min(cap, len(data))):
            if data[i] == 0x0A:
                return i + 1, i + 1, "newline"
        return min(cap, len(data)), min(cap, len(data)), "size" if len(data) > cap else "end"
    if fn in ("gets", "getline"):
        i = data.find(b"\n")
        return (i + 1, i if fn == "gets" else i + 1, "newline") if i >= 0 else (len(data), len(data), "end")
    if fn == "scanf":
        i = 0
        while i < len(data) and data[i] in WS:
            i += 1
        j = i
        while j < len(data) and data[j] not in WS and (size is None or j - i < size):
            j += 1
        why = "space" if j < len(data) and data[j] in WS else "size" if size is not None and j - i >= size else "end"
        return j, j - i, why
    return len(data), len(data), "end"


def _on_return(site: dict) -> None:
    call = STATE["pending"].pop(site["ret"], None)
    if call is None:
        return
    fn = site["fn"]
    stream, cur = STATE["stream"], STATE["cursor"]
    _trace("return", fn, "stream", len(stream), "cursor", cur, "pid", STATE["pid"], api.pid())
    rest = bytes(stream[cur:])
    if call.get("char"):  # getchar & co: one byte (or EOF)
        c = _ret() & 0xFFFFFFFF
        if c != 0xFFFFFFFF and rest[:1] == bytes([c & 0xFF]):
            STATE["cursor"] = cur + 1
        return
    if fn in ("read", "fread"):
        got = _ret()
        if fn == "read" and call.get("fd") not in (0, None):
            return
        if got <= 0 or got > (call["size"] or got):
            return
        buf = _mem(call["buf"], got)
        if rest.startswith(buf):
            took = got
        else:
            at = rest.find(buf[: min(16, len(buf))]) if buf else -1
            if at > 0:  # stdio read ahead: the bytes before were swallowed into stdin's buffer
                seg = _seg_at(cur)
                _note("warn", seg, site, f"read() got bytes from further along: the {at} bytes before them were already "
                      "read into stdio's buffer by an earlier fgets/scanf, so read() never sees them "
                      "(the program's stdin is buffered; send that input separately, after the earlier read returns)",
                      kind="readahead", skipped=at)
                cur += at
                rest = rest[at:]
                took = got if rest.startswith(buf) else 0
            else:
                return  # not data the script sent (typed by hand, or another source)
        seg = _seg_at(cur)
        if seg and cur + took < seg["end"] - (1 if seg["nl"] else 0):
            left = seg["end"] - (cur + took)
            _note("note", seg, site, f"read({call['size']:#x}) took {took} of the {seg['end'] - cur} bytes from this send; "
                  f"{left} stay for the next read", kind="split", took=took, left=left)
        STATE["received"].append({"addr": call["buf"], "data": buf, "seg": seg})
        STATE["cursor"] = cur + took
        del STATE["received"][:-20]
        return
    if fn == "getline":
        try:
            call["buf"] = int.from_bytes(_mem(call["bufp"], api.ptrsize()), "little")
        except Exception:  # noqa: BLE001
            return
    if fn == "scanf" and not call.get("simple"):
        return
    took, stored, why = _consume(fn, rest, call["size"])
    if took == 0 and not rest:
        return
    try:
        got = _mem(call["buf"], max(1, stored))[:stored]
    except Exception as e:  # noqa: BLE001
        _trace("read failed", e)
        return
    expect = rest[:took]
    if fn == "scanf":
        expect = expect.lstrip(WS)
    if fn == "gets":
        expect = expect[:stored]
    _trace("consume", fn, took, stored, why, got, expect[:stored], cur)
    if got != expect[:stored]:
        return  # out of sync (input not from the script): don't guess
    seg = _seg_at(cur)
    STATE["cursor"] = cur + took
    STATE["received"].append({"addr": call["buf"], "data": got, "seg": seg})
    del STATE["received"][:-20]
    if not seg:
        return
    stop_at = cur + took - (1 if why == "newline" else 0)  # offset in the stream of the byte it stopped at
    inside = stop_at < seg["end"] - (1 if seg["nl"] else 0)
    if not inside:
        return
    off = stop_at - seg["start"]
    left = seg["end"] - (cur + took)
    if why in ("newline", "space"):
        b = stream[stop_at]
        body = bytes(stream[seg["start"]:seg["end"] - (1 if seg["nl"] else 0)])
        # In binary data (a p64 with a 0x0a in it) that's the classic bug; in text lines it's
        # usually several answers sent at once on purpose.
        binary = any(not (32 <= x < 127 or x in b"\n\t") for x in body)
        _note("warn" if binary else "note", seg, site, f"{fn} stopped at {_show(b)} at offset {off} of this send: it took {stored} bytes, "
              f"the other {left} stay in stdin for the next read", offset=off, kind="cut", byte=b)
    elif why == "size":
        _note("warn", seg, site, f"{fn} reads at most {stored} bytes here ({'size' if fn == 'fgets' else 'width'} "
              f"{call['size']}): {left} bytes of this send stay in stdin for the next read", offset=off, kind="size")


# ---------------------------------------------------------------- rpc


@rpc("payload.status")
def payload_status(params: dict) -> dict:
    """Input sites in this binary and the notes from the current process."""
    pid = api.pid()
    return {"pid": pid, "armed": STATE["armed_for"] == pid and bool(STATE["bps"]),
            "sites": [{"fn": s["fn"], "where": s["where"], "func": s["func"], "addr": api.hx(s["call"])} for s in STATE["sites"]],
            "notes": STATE["notes"] if STATE["pid"] == pid else [], "sent": len(STATE["stream"]), "consumed": STATE["cursor"],
            "trace": STATE["trace"][-30:] if params.get("trace") else None}


@rpc("payload.sites")
def payload_sites(params: dict) -> dict:
    """Static list (no process needed beyond symbols): which input functions this binary calls, where."""
    return {"sites": [{"fn": s["fn"], "where": s["where"], "func": s["func"], "addr": api.hx(s["call"])} for s in find_sites()]}
