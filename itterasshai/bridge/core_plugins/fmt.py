"""Format string kit.

- fmt.sites: every printf-family call in the binary's own code, and where its format comes from:
  a constant in .rodata (fine) or data (a buffer on the stack/heap/.bss: the classic bug). The
  format register is followed backwards a few instructions (gcc -O0 goes through rax).
- fmt.at: stopped at such a call (or at printf's first instruction): the format string, and every
  argument slot %1$p..%N$p with its value and what it is (the canary, compared with the real one;
  libc/binary/stack/heap addresses with symbols), and which %N$ reaches the start of your input.
- fmt.payload: %n writes with pwntools' fmtstr_payload, plus what would cut it (a 0x0a for fgets).
"""

from __future__ import annotations

import re

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

# function -> index of the format argument (0-based)
FMT_ARG = {"printf": 0, "vprintf": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1, "vfprintf": 1, "vsprintf": 1,
           "snprintf": 2, "vsnprintf": 2, "syslog": 1, "err": 1, "warn": 0, "wprintf": 0, "asprintf": 1}
ARGREGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_R32 = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "eax": "rax", "ebx": "rbx", "r8d": "r8", "r9d": "r9",
        "r10d": "r10", "r11d": "r11", "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15"}


def _base(sym: str | None) -> str:
    n = (sym or "").split("@")[0].split("+")[0]
    n = re.sub(r"^__(\w+)_chk$", r"\1", n)
    return n


def _reg64(r: str) -> str:
    return _R32.get(r, r)


def _origin(insns: list[dict], i: int, reg: str) -> dict:
    """Where `reg` got its value before instruction i: {kind: const|stack|data|unknown, ...}."""
    reg = _reg64(reg)
    for j in range(i - 1, max(-1, i - 12), -1):
        ins = insns[j]
        m, ops = ins["mnemonic"], ins["op_str"]
        parts = [p.strip() for p in ops.split(",", 1)]
        if len(parts) != 2 or _reg64(parts[0]) != reg:
            if ins.get("is_call"):
                return {"kind": "unknown", "why": "a call in between"}
            continue
        src = parts[1]
        if m == "mov" and re.fullmatch(r"[re]?[a-z0-9]+", src) and not src.startswith("0x") and _reg64(src) in (*ARGREGS, "rax", "rbx", "r10", "r11", "r12", "r13", "r14", "r15"):
            reg = _reg64(src)
            continue
        if m == "lea" and "rip" in src:
            mm = re.search(r"rip ([+-]) (0x[0-9a-f]+)", src)
            if mm:
                d = int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1)
                a = int(ins["addr"], 16) + ins["size"] + d
                return _classify_ptr(a)
        if m == "mov" and re.fullmatch(r"0x[0-9a-f]+", src):
            return _classify_ptr(int(src, 16))
        if m == "lea" and re.search(r"\[(rbp|rsp|ebp|esp)", src):
            return {"kind": "stack", "why": f"a stack buffer ({src})"}
        if m == "mov" and "[" in src:
            return {"kind": "data", "why": f"loaded from memory ({src})"}
        return {"kind": "unknown", "why": f"{m} {ops}"}
    return {"kind": "unknown", "why": "set further back"}


def _classify_ptr(a: int) -> dict:
    sec = api.section_of(a) or ""
    try:
        text = api.read_mem(a, 64).split(b"\0", 1)[0].decode("latin-1") if api.inferior_state() == "stopped" else None
    except Exception:  # noqa: BLE001
        text = None
    if sec in (".rodata", ".rodata1") or sec.startswith(".rodata"):
        return {"kind": "const", "why": f"constant in {sec}", "addr": api.hx(a), "text": text}
    return {"kind": "data", "why": f"a buffer in {sec or 'memory'}", "addr": api.hx(a), "text": text}


@rpc("fmt.sites")
def fmt_sites(params: dict) -> dict:
    base = api.load_base() or 0
    out = []
    for r in api._elf_tables()["funcs"]:
        if not r.get("size"):
            continue
        start = r["start"] + base
        try:
            insns = api.function_listing(start, start + r["size"], cap=3000)
        except Exception:  # noqa: BLE001
            continue
        for i, ins in enumerate(insns):
            if not ins.get("is_call"):
                continue
            fn = _base(ins.get("target_sym"))
            if fn not in FMT_ARG:
                continue
            if api.ptrsize() == 8:
                o = _origin(insns, i, ARGREGS[FMT_ARG[fn]])
            else:
                o = {"kind": "unknown", "why": "i386: arguments on the stack"}
            out.append({"fn": fn, "addr": ins["addr"], "where": ins.get("sym") or ins["addr"], "func": r["name"],
                        "format": o["kind"], "why": o["why"], "text": o.get("text"), "suspicious": o["kind"] in ("stack", "data")})
    return {"sites": out}


# ---------------------------------------------------------------- at a printf call


def _canary() -> int | None:
    try:
        if api.ptrsize() == 8:
            fs = int(gdb.parse_and_eval("$fs_base"))
            return int.from_bytes(api.read_mem(fs + 0x28, 8), "little")
        gs = int(gdb.parse_and_eval("$gs_base"))
        return int.from_bytes(api.read_mem(gs + 0x14, 4), "little")
    except Exception:  # noqa: BLE001
        return None


def _where() -> tuple[str, int, int] | None:
    """(function, format arg index, stack args start) if pc is at a printf-family call or entry."""
    pc = api.pc()
    sp = api.sp()
    if pc is None or sp is None:
        return None
    w = api.ptrsize()
    sym = api.symbol(pc) or ""
    if "+" not in sym and _base(sym) in FMT_ARG:  # stopped at printf's first instruction: [sp] is the return address
        return _base(sym), FMT_ARG[_base(sym)], sp + w
    try:
        ins = api.function_listing(pc, pc + 16, cap=1)
    except Exception:  # noqa: BLE001
        return None
    if ins and ins[0].get("is_call") and _base(ins[0].get("target_sym")) in FMT_ARG:
        fn = _base(ins[0].get("target_sym"))
        return fn, FMT_ARG[fn], sp
    return None


def _kind(v: int, canary: int | None) -> dict:
    if canary and v == canary:
        return {"kind": "canary", "label": "the stack canary"}
    p = api.page_of(v) if v > 0x1000 else None
    if p is None:
        return {"kind": "value", "label": str(v) if v < 1 << 32 else ""}
    k = api.kind_of_page(p)
    sym = api.symbol(v)
    obj = (p.objfile or "").rsplit("/", 1)[-1]
    if k == "code" or k == "data":
        kind = "libc" if "libc" in obj else "binary" if obj and (api.progfile() or "").endswith(obj) else k
    else:
        kind = k
    return {"kind": kind, "label": " ".join(x for x in (sym and f"<{sym}>", obj) if x)}


@rpc("fmt.at")
def fmt_at(params: dict) -> dict:
    """{count?} → the format string and the argument slots at this printf-family call."""
    api.require_stopped()
    at = _where()
    if at is None:
        raise BridgeError(GDB_ERROR, "stop at a printf-family call (a breakpoint on the call, or on printf itself)")
    fn, fi, stack = at
    w = api.ptrsize()
    count = max(8, min(int(params.get("count") or 40), 200))
    regs = dict(api.regs())
    if w == 8:
        args = [("reg", r, regs.get(r)) for r in ARGREGS] + [("stack", api.hx(stack + k * w), None) for k in range(count)]
    else:
        args = [("stack", api.hx(stack + k * w), None) for k in range(count + 6)]
    vals = []
    for kind, where, v in args:
        if kind == "stack":
            try:
                v = int.from_bytes(api.read_mem(int(where, 16), w), "little")
            except Exception:  # noqa: BLE001
                v = None
        vals.append((kind, where, v))
    fmt_ptr = vals[fi][2]
    fmt_text = None
    try:
        fmt_text = api.read_mem(fmt_ptr, 160).split(b"\0", 1)[0].decode("latin-1") if fmt_ptr else None
    except Exception:  # noqa: BLE001
        pass
    canary = _canary()
    slots = []
    first = fi + 1  # %1$ is the argument after the format
    input_at = None
    head = None
    try:
        head = api.read_mem(fmt_ptr, w) if fmt_ptr else None
    except Exception:  # noqa: BLE001
        pass
    for idx in range(first, len(vals)):
        kind, where, v = vals[idx]
        n = idx - fi
        row = {"n": n, "where": where if kind == "stack" else f"${where}", "value": api.hx(v) if v is not None else None, **(_kind(v, canary) if v is not None else {"kind": "?", "label": ""})}
        if kind == "stack" and fmt_ptr and int(where, 16) == fmt_ptr:
            row["input"] = True
            input_at = input_at or n
        elif head and v is not None and v.to_bytes(w, "little") == head:
            row["input"] = True
            input_at = input_at or n
        slots.append(row)
    fmt_page = api.page_of(fmt_ptr) if fmt_ptr else None
    return {"fn": fn, "format": {"addr": api.hx(fmt_ptr) if fmt_ptr else None, "text": fmt_text,
                                 "region": api.kind_of_page(fmt_page) if fmt_page else None,
                                 "section": api.section_of(fmt_ptr) if fmt_ptr else None},
            "slots": slots, "input_at": input_at, "canary": api.hx(canary) if canary else None,
            "dangerous": bool(fmt_page and fmt_page.write)}


# ---------------------------------------------------------------- payload


@rpc("fmt.payload", main_thread=False)
def fmt_payload(params: dict) -> dict:
    """{offset, writes: {addr: value}, written?: bytes printed before, size?: byte|short|int} →
    pwntools' fmtstr_payload, as hex and a Python literal."""
    try:
        from pwnlib.context import context
        from pwnlib.fmtstr import fmtstr_payload
    except ImportError:
        raise BridgeError(GDB_ERROR, "pwntools isn't installed for GDB's Python (pip install pwntools)") from None
    writes = {int(str(k), 0): int(str(v), 0) for k, v in (params.get("writes") or {}).items() if str(k).strip() and str(v).strip()}
    if not writes:
        raise BridgeError(GDB_ERROR, "add at least one address = value")
    offset = int(params["offset"])
    size = str(params.get("size") or "byte")
    with context.local(arch="amd64" if api.ptrsize() == 8 else "i386", log_level="error"):
        p = fmtstr_payload(offset, writes, numbwritten=int(params.get("written") or 0), write_size=size)
    bad = [{"offset": i, "byte": b} for i, b in enumerate(p) if b in (0x0A,)]
    return {"hex": p.hex(), "repr": repr(p), "length": len(p), "newlines": bad,
            "note": ("contains 0x0a: fgets/gets stop there; reorder writes or use read()" if bad else None)}
