"""ROP chain view: the stack read as a chain.

From where a chain starts (a `ret` about to pop a gadget), each slot is decoded:
- a gadget (code that reaches `ret` in a few instructions): its instructions, and for each
  `pop reg` the next slot's value (what the register gets);
- a function (a symbol's start, or a PLT stub): a call, with its arguments from the registers the
  chain set so far (x86-64: rdi, rsi, rdx, rcx, r8, r9) or the slots after it (i386);
- `ret` alone: stack alignment.
The start is remembered for the process, so while you step through the chain the links behind
rsp show as done and the next one is marked.
"""

from __future__ import annotations

import re

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.registry import StopContext, on_stop, rpc

STATE: dict = {"pid": None, "anchor": None}
ARGS64 = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_POP = re.compile(r"^pop$")
MAX_SLOTS = 48


def _q(addr: int) -> int | None:
    try:
        return int.from_bytes(api.read_mem(addr, api.ptrsize()), "little")
    except Exception:  # noqa: BLE001
        return None


def _executable(v: int) -> bool:
    p = api.page_of(v) if v else None
    return bool(p is not None and p.execute)


_CACHE: dict = {}  # addr -> gadget insns | None, and ("ret?", pc) -> bool; per process


def _call_len(modrm: int, sib: int | None) -> int:
    """Length of `ff /2` (call r/m) from its ModRM (and SIB) byte, opcode included."""
    mod, rm = modrm >> 6, modrm & 7
    n = 2 + (1 if rm == 4 and mod != 3 else 0)  # opcode + modrm (+ SIB)
    if mod == 0 and rm == 5:
        return n + 4  # [rip + disp32]
    if mod == 0 and rm == 4 and sib is not None and sib & 7 == 5:
        return n + 4  # [index*s + disp32]
    return n + (1 if mod == 1 else 4 if mod == 2 else 0)


def _after_call(v: int) -> bool:
    """Is v right after a call instruction? Then it's a return address, not a gadget: the stack
    is full of those, and the code after a call often ends in a short `...; ret`."""
    try:
        b = api.read_mem(v - 8, 8)
    except Exception:  # noqa: BLE001
        return False
    if b[3] == 0xE8:  # call rel32, ending at v
        return True
    for n in (2, 3, 4, 6, 7):  # call r/m (ff /2) of each possible length ending exactly at v
        i = 8 - n
        if b[i] == 0xFF and (b[i + 1] >> 3) & 7 == 2:
            sib = b[i + 2] if i + 2 < 8 else None
            if _call_len(b[i + 1], sib) == n:
                return True
        if i >= 1 and 0x40 <= b[i - 1] <= 0x4F and b[i] == 0xFF and (b[i + 1] >> 3) & 7 == 2:  # REX prefix
            sib = b[i + 2] if i + 2 < 8 else None
            if _call_len(b[i + 1], sib) == n:
                return True
    return False


def _gadget(v: int) -> list[dict] | None:
    """Instructions from v up to a ret (≤ 6, no calls or jumps), or None."""
    if v in _CACHE:
        return _CACHE[v]
    _CACHE[v] = g = _gadget_uncached(v)
    return g


def _gadget_uncached(v: int) -> list[dict] | None:
    try:
        insns = api.function_listing(v, v + 48, cap=6)
    except Exception:  # noqa: BLE001
        return None
    out = []
    for i in insns:
        out.append(i)
        if i["is_ret"]:
            return out
        if i["is_call"] or i["is_jump"] or i["mnemonic"] in ("leave", "hlt", "int3") or i["mnemonic"].startswith("j"):
            return None
    return None


def _string(v: int) -> str | None:
    try:
        raw = api.read_mem(v, 48).split(b"\0", 1)[0]
    except Exception:  # noqa: BLE001
        return None
    return raw.decode("latin-1") if len(raw) >= 2 and all(32 <= b < 127 for b in raw) else None


def _show(v: int | None) -> dict | None:
    if v is None:
        return None
    sym = api.symbol(v) if v > 0x1000 else None
    return {"value": api.hx(v), "sym": sym, "str": _string(v) if v > 0x1000 else None}


def classify(v: int) -> tuple[str, dict]:
    """('function'|'gadget'|'ret'|'data', details) for a slot's value."""
    if not v or not _executable(v):
        return "data", {}
    sym = api.symbol(v) or ""
    if sym and "+" not in sym:
        return "function", {"name": sym}
    if _after_call(v):
        return "data", {"retaddr": True}
    g = _gadget(v)
    if g is None:
        return "data", {}
    if len(g) == 1:
        return "ret", {"insns": g}
    return "gadget", {"insns": g, "sym": sym}


def decode(start: int, limit: int = MAX_SLOTS) -> list[dict]:
    w = api.ptrsize()
    regs: dict[str, int | None] = {}
    links: list[dict] = []
    i = 0
    while i < limit:
        slot = start + i * w
        v = _q(slot)
        if v is None:
            break
        kind, d = classify(v)
        if kind == "data":
            break
        link = {"slot": api.hx(slot), "value": api.hx(v), "kind": kind, "slots": 1}
        if kind in ("gadget", "ret"):
            text, sets = [], []
            for ins in d["insns"]:
                text.append(f"{ins['mnemonic']} {ins['op_str']}".strip())
                m = ins["mnemonic"]
                ops = ins["op_str"]
                if m == "pop":
                    i += 1
                    val = _q(start + i * w)
                    regs[ops] = val
                    sets.append({"reg": ops, "slot": api.hx(start + i * w), **(_show(val) or {})})
                    link["slots"] += 1
                elif m == "ret" and ops:
                    try:
                        skip = int(ops, 0) // w
                    except ValueError:
                        skip = 0
                    i += skip
                    link["slots"] += skip
                elif m not in ("ret", "nop", "endbr64", "endbr32"):
                    dest = ops.split(",")[0].strip()
                    if dest in regs or dest in ARGS64 or dest in ("rax", "eax"):
                        regs[dest] = None  # changed by an instruction we don't evaluate
            link["text"] = "; ".join(text)
            last = d["insns"][-1]
            link["end"] = api.hx(int(last["addr"], 16) + last["size"])
            link["sym"] = d.get("sym")
            link["sets"] = sets
        else:  # a function: called with what the chain put in the argument registers
            name = d["name"]
            if w == 8:
                args = [{"reg": r, **(_show(regs.get(r)) or {"value": None})} for r in ARGS64[:3]]
            else:
                args = [{"reg": f"arg{k}", **(_show(_q(slot + (2 + k) * w)) or {"value": None})} for k in range(3)]
            link.update(name=name, args=args)
            regs = {}  # the call clobbers the argument registers
        links.append(link)
        i += 1
    return links


def _anchor_now() -> int | None:
    """Where a chain starts at this stop: remembered for the process, or rsp when pc is at a
    `ret` about to pop a gadget/function, or when [rsp] already is one (just overflowed)."""
    pid, rsp, pc = api.pid(), api.sp(), api.pc()
    if pid != STATE["pid"]:
        STATE.update(pid=pid, anchor=None)
        _CACHE.clear()
    if rsp is None or pc is None:
        return None
    anchor = STATE["anchor"]
    if anchor is not None and not (rsp - 0x400 <= anchor <= rsp + 8 * MAX_SLOTS):
        anchor = STATE["anchor"] = None  # the stack moved on (a new frame far away)
    # Cheap first: only at a `ret` (about to pop the first link) or while a chain is known.
    key = ("ret?", pc)
    if key not in _CACHE:
        try:
            insn = api.function_listing(pc, pc + 16, cap=1)
            _CACHE[key] = bool(insn and insn[0]["is_ret"])
        except Exception:  # noqa: BLE001
            _CACHE[key] = False
    at_ret = _CACHE[key]
    if not at_ret:
        return anchor
    top = _q(rsp)
    kind, _ = classify(top) if top else ("data", {})
    if kind in ("gadget", "ret", "function"):
        if anchor is None or rsp < anchor:
            # a chain starts where the gadgets start: walk back over gadget slots just below
            anchor = rsp
        STATE["anchor"] = anchor
    return STATE["anchor"]


@on_stop("rop", order=40, budget_ms=60)
def rop_slice(ctx: StopContext) -> dict | None:
    start = _anchor_now()
    if start is None:
        return None
    links = decode(start)
    if not links or (len(links) == 1 and links[0]["kind"] == "ret"):
        return None
    rsp, pc = api.sp() or 0, api.pc() or 0
    w = api.ptrsize()
    marked_next = False
    for ln in links:
        slot = int(ln["slot"], 16)
        if _inside(pc, ln) and slot < rsp:  # popped, and pc is in it
            ln["state"] = "now"
        elif slot + ln["slots"] * w <= rsp:
            ln["state"] = "done"
        elif not marked_next:
            ln["state"], marked_next = "next", True
        else:
            ln["state"] = "later"
    return {"start": api.hx(start), "links": links, "pc": api.hx(pc), "rsp": api.hx(rsp)}


def _inside(pc: int, ln: dict) -> bool:
    return "end" in ln and int(ln["value"], 16) <= pc < int(ln["end"], 16)


@rpc("rop.decode")
def rop_decode(params: dict) -> dict:
    """{addr}: decode the stack from any address as a chain (e.g. a slot you clicked)."""
    api.require_stopped()
    a = int(gdb.parse_and_eval(str(params["addr"]))) & api.ptrmask()
    return {"start": api.hx(a), "links": decode(a)}
