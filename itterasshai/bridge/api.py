"""The only module that touches pwndbg internals.

When pwndbg changes, fix it here. Plugins should prefer these helpers over
importing pwndbg directly. Everything here must run on GDB's main thread.

Numbers that can be addresses are returned as hex strings ("0x401196"),
because JSON numbers lose precision above 2**53.
"""

from __future__ import annotations

import gdb
import pwndbg
import pwndbg.aglib.regs_mod  # noqa: F401  (pwndbg.aglib.regs is an instance, not a module)
import pwndbg.aglib.symbol
import pwndbg.aglib.vmmap
import pwndbg.chain

from .errors import NO_PROCESS, RUNNING, BridgeError


def hx(value: int | None) -> str | None:
    return None if value is None else hex(value)


# --------------------------------------------------------------- process state


def inferior_state() -> str:
    """'none' (no process), 'running' or 'stopped'."""
    th = gdb.selected_thread()
    if th is None or not th.is_valid():
        return "none"
    return "running" if th.is_running() else "stopped"


def pid() -> int | None:
    inf = gdb.selected_inferior()
    return inf.pid or None


def progfile() -> str | None:
    try:
        return gdb.current_progspace().filename
    except Exception:  # noqa: BLE001
        return None


def elf_info(path: str | None = None) -> dict:
    """Entry point, PIE and dynamic-ness straight from the ELF headers (works before `run`)."""
    import struct

    path = path or progfile()
    if not path:
        return {}
    with open(path, "rb") as f:
        hdr = f.read(64)
        if hdr[:4] != b"\x7fELF":
            return {}
        is64, little = hdr[4] == 2, hdr[5] == 1
        e = "<" if little else ">"
        e_type = struct.unpack_from(e + "H", hdr, 16)[0]
        if is64:
            entry, phoff = struct.unpack_from(e + "QQ", hdr, 0x18)
            phentsize, phnum = struct.unpack_from(e + "HH", hdr, 0x36)
        else:
            entry, phoff = struct.unpack_from(e + "II", hdr, 0x18)
            phentsize, phnum = struct.unpack_from(e + "HH", hdr, 0x2A)
        dynamic = False
        for k in range(min(phnum, 256)):
            f.seek(phoff + k * phentsize)
            if struct.unpack(e + "I", f.read(4))[0] == 3:  # PT_INTERP
                dynamic = True
                break
    return {"entry": hex(entry), "pie": e_type == 3, "dynamic": dynamic, "bits": 64 if is64 else 32}


def require_stopped() -> None:
    state = inferior_state()
    if state == "none":
        raise BridgeError(NO_PROCESS, "no process is running")
    if state == "running":
        raise BridgeError(RUNNING, "the program is running; pause it first")


# --------------------------------------------------------------- environment


def versions() -> dict:
    return {"gdb": gdb.VERSION, "pwndbg": getattr(pwndbg, "__version__", None)}


def arch() -> dict:
    name = None
    try:
        name = gdb.selected_inferior().architecture().name()  # works before the process starts
    except (gdb.error, AttributeError, RuntimeError):
        try:
            name = pwndbg.aglib.arch.name
        except Exception:  # noqa: BLE001
            name = None
    try:
        ptrsize = pwndbg.aglib.arch.ptrsize
    except Exception:  # noqa: BLE001 - before a file is loaded
        ptrsize = None
    return {"name": name, "ptrsize": ptrsize}


# --------------------------------------------------------------- registers


# Segment/control registers are in pwndbg's `common` set but not in its context view; the
# panel shows what `context regs` shows: general purpose + frame/stack/pc + flags.
_HIDDEN_REGS = {"cs", "ss", "ds", "es", "fs", "gs", "fs_base", "gs_base", "cr0", "cr2", "cr3", "cr4", "cr8", "efer"}


def regs() -> list[tuple[str, int | None]]:
    """(name, value) for the registers pwndbg's context shows, in pwndbg's order."""
    require_stopped()
    r = pwndbg.aglib.regs
    out = []
    for name in r.common:
        if name in _HIDDEN_REGS:
            continue
        value = r.read_reg(name)
        if value is not None:
            out.append((name, value))
    return out


def pc() -> int | None:
    require_stopped()
    return pwndbg.aglib.regs.pc


def sp() -> int | None:
    require_stopped()
    return pwndbg.aglib.regs.sp


def chain_text(value: int, limit: int = 2) -> str:
    """pwndbg's telescope-style description of a value (contains ANSI colors)."""
    try:
        return pwndbg.chain.format(value, limit=limit)
    except Exception:  # noqa: BLE001 - unmapped/odd values: just no annotation
        return ""


# --------------------------------------------------------------- addresses


def ptrsize() -> int:
    return pwndbg.aglib.arch.ptrsize


def ptrmask() -> int:
    return (1 << (8 * ptrsize())) - 1


def symbol(addr: int) -> str | None:
    try:
        return pwndbg.aglib.symbol.resolve_addr(addr)
    except Exception:  # noqa: BLE001
        return None


def page_of(addr: int):
    try:
        return pwndbg.aglib.vmmap.find(addr)
    except Exception:  # noqa: BLE001
        return None


def kind_of_page(p) -> str:
    if p is None:
        return "none"
    if p.is_stack:
        return "stack"
    if p.is_heap or p.objfile == "[heap]":
        return "heap"
    if p.execute:
        return "code"
    return "data"


def describe_addr(addr: int) -> dict:
    p = page_of(addr)
    return {
        "addr": hx(addr), "sym": symbol(addr), "kind": kind_of_page(p),
        "perm": p.permstr if p else None, "objfile": p.objfile if p else None,
        "offset": hx(addr - p.start) if p else None,
    }


def _with_register_sigils(expr: str) -> str:
    """'rsp+0x40' → '$rsp+0x40' for every bare register name (pwndbg users type them bare)."""
    import re

    try:
        names = set(pwndbg.aglib.regs.all)
    except Exception:  # noqa: BLE001
        names = set()
    return re.sub(r"(?<![\w$])([a-z][a-z0-9]*)\b", lambda m: f"${m.group(1)}" if m.group(1) in names else m.group(1), expr)


def resolve(expr: str) -> int:
    """Evaluate a GDB expression ('rsp+0x40', 'main', '$rip', '0x401000') to an address.

    Bare register names work too: if GDB can't find a symbol, retry with `$reg`.
    """
    try:
        v = gdb.parse_and_eval(expr)
    except gdb.error as first:
        alt = _with_register_sigils(expr)
        if alt == expr:
            raise
        try:
            v = gdb.parse_and_eval(alt)
        except gdb.error:
            raise first from None
    if v.type.code == gdb.TYPE_CODE_FUNC:
        v = v.address
    return int(v) & ptrmask()


# --------------------------------------------------------------- disassembly


def disasm(addr: int | None = None, before: int = 6, after: int = 10, anchor: int | None = None) -> dict:
    """Instructions around `addr` (default: pc).

    anchor: disassemble linearly from this address instead of centering. Used to
    keep the window still while pc moves inside it, so the UI's current-line
    marker can slide instead of the whole list jumping.
    """
    import pwndbg.aglib.disasm.disassembly as dis

    require_stopped()
    pc = pwndbg.aglib.regs.pc
    at = pc if addr is None else addr
    if anchor is not None:
        insns, _, _ = dis.near(anchor, before + after + 1, 0, linear=True)
    else:
        insns, _, _ = dis.near(at, after, before)
    out = [insn_dict(i) for i in insns]
    cur = next((k for k, i in enumerate(insns) if i.address == pc), None)
    return {"pc": hx(pc), "insns": out, "current": cur, "source": source_line(pc)}


def insn_dict(i) -> dict:
    target = i.target if i.has_jump_target else None
    call = i.mnemonic.startswith("call")
    d = {
        "addr": hx(i.address),
        "sym": symbol(i.address),
        "mnemonic": i.mnemonic,
        "op_str": i.op_str,
        "size": i.size,
        "ann": i.annotation or "",
        "target": hx(target),
        "is_call": call,
        "is_jump": bool(i.has_jump_target) and not call,
        "is_ret": i.mnemonic.startswith("ret"),
    }
    if call:
        d["call_kind"] = call_kind(target)
        d["target_sym"] = symbol(target) if target is not None else None
    # pwndbg emulates the instruction at pc: for a conditional jump it knows if it will be taken.
    cond = getattr(getattr(i, "condition", None), "name", None)
    if cond in ("TRUE", "FALSE"):
        d["taken"] = cond == "TRUE"
    return d


def call_kind(target: int | None) -> str:
    """Where a call goes: 'user' (this binary's own code), 'plt', 'lib' or 'indirect' (unknown).

    Step-into enters 'user' calls and steps over the rest, like a source debugger does
    for functions without line info: nobody wants F7 to land in _dl_runtime_resolve.
    """
    if target is None:
        return "indirect"
    name = symbol(target) or ""
    if "@plt" in name:
        return "plt"
    prog = progfile()
    p = page_of(target)
    if p is None or not prog:
        return "indirect"
    import os

    if os.path.realpath(p.objfile or "") != os.path.realpath(prog):
        return "lib"
    sec = section_of(target)
    return "plt" if sec and sec.startswith(".plt") else "user"


# --------------------------------------------------------------- functions & symbols (main binary)


_CRT = {
    "_start", "_init", "_fini", "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
    "frame_dummy", "__libc_csu_init", "__libc_csu_fini", "_dl_relocate_static_pie", "__libc_start_main",
}
_ELF_CACHE: dict = {}


def load_base() -> int:
    """Where the main binary is loaded (0 for non-PIE, or before `run`)."""
    if inferior_state() == "none":
        return 0
    try:
        import pwndbg.aglib.elf as elf

        info = elf_info()
        if not info.get("pie"):
            return 0
        e = elf.exe()
        return int(e.address) if e is not None else 0
    except Exception:  # noqa: BLE001
        return 0


def _elf_tables() -> dict:
    """Functions, objects and sections from the main binary's symbol tables (cached per file)."""
    import os

    from elftools.elf.elffile import ELFFile

    path = progfile()
    if not path:
        return {"funcs": [], "objects": [], "sections": []}
    key = (path, os.path.getmtime(path))
    if _ELF_CACHE.get("key") == key:
        return _ELF_CACHE["val"]
    funcs: dict[int, dict] = {}
    objects: dict[int, dict] = {}
    sections = []
    with open(path, "rb") as f:
        ef = ELFFile(f)
        names = [sec.name for sec in ef.iter_sections()]
        for sec in ef.iter_sections():
            if sec["sh_addr"] and sec["sh_flags"] & 2:  # SHF_ALLOC
                sections.append({"name": sec.name, "start": sec["sh_addr"], "end": sec["sh_addr"] + sec["sh_size"]})
        for tab in (".symtab", ".dynsym"):
            st = ef.get_section_by_name(tab)
            if st is None:
                continue
            for sym in st.iter_symbols():
                typ, idx, addr = sym["st_info"]["type"], sym["st_shndx"], sym["st_value"]
                if not addr or not isinstance(idx, int) or not sym.name:
                    continue
                sec = names[idx] if idx < len(names) else ""
                row = {"name": sym.name.split("@")[0], "start": addr, "size": sym["st_size"], "section": sec,
                       "global": sym["st_info"]["bind"] != "STB_LOCAL"}
                if typ == "STT_FUNC":
                    funcs.setdefault(addr, row)
                elif typ == "STT_OBJECT":
                    objects.setdefault(addr, row)
    val = {"funcs": sorted(funcs.values(), key=lambda r: r["start"]),
           "objects": sorted(objects.values(), key=lambda r: r["start"]), "sections": sections}
    _ELF_CACHE.update(key=key, val=val)
    return val


def section_of(addr: int) -> str | None:
    base = load_base()
    for s in _elf_tables()["sections"]:
        if s["start"] + base <= addr < s["end"] + base:
            return s["name"]
    return None


def functions() -> list[dict]:
    """The main binary's functions (user code first in the UI), plus its PLT stubs."""
    import re

    base = load_base()
    out = []
    for r in _elf_tables()["funcs"]:
        kind = "crt" if r["name"] in _CRT or r["name"].startswith("_") else "user"
        out.append({"name": r["name"], "addr": hx(r["start"] + base), "size": r["size"], "kind": kind, "section": r["section"]})
    seen = {o["name"] for o in out}
    try:
        text = gdb.execute("info functions @plt$", to_string=True)
    except gdb.error:
        text = ""
    for m in re.finditer(r"^(0x[0-9a-f]+)\s+(\S+@plt)$", text, re.M):
        addr = int(m.group(1), 16)
        if m.group(2) not in seen and section_of(addr):
            out.append({"name": m.group(2), "addr": hx(addr), "size": None, "kind": "plt", "section": section_of(addr)})
            seen.add(m.group(2))
    return out


def function_bounds(addr: int) -> dict | None:
    """[start, end) of the function containing addr: debug info, then GDB's symbols, then the ELF table."""
    try:
        blk = gdb.block_for_pc(addr)
        while blk is not None and blk.function is None:
            blk = blk.superblock
        if blk is not None and blk.start <= addr < blk.end:
            return {"name": blk.function.name, "start": hx(blk.start), "end": hx(blk.end), "from": "debug"}
    except (RuntimeError, gdb.error):
        pass
    try:
        r = pwndbg.aglib.symbol.resolve_function_boundaries(addr)
    except Exception:  # noqa: BLE001
        r = None
    if r and r[0] <= addr < r[1]:
        name = (symbol(r[0]) or "").split("+")[0] or None
        return {"name": name, "start": hx(r[0]), "end": hx(r[1]), "from": "symbol"}
    base = load_base()
    for f in _elf_tables()["funcs"]:
        s = f["start"] + base
        if f["size"] and s <= addr < s + f["size"]:
            return {"name": f["name"], "start": hx(s), "end": hx(s + f["size"]), "from": "elf"}
    return None


def function_listing(start: int, end: int, cap: int = 4000) -> list[dict]:
    """Every instruction in [start, end), linearly (chunked: pwndbg's cost grows with the count)."""
    import pwndbg.aglib.disasm.disassembly as dis

    out: list[dict] = []
    at = start
    while at < end and len(out) < cap:
        insns, _, _ = dis.near(at, 96, 0, linear=True)
        if not insns:
            break
        progressed = False
        for i in insns:
            if i.address < at:
                continue
            if i.address >= end or len(out) >= cap:
                at = end
                break
            out.append(insn_dict(i))
            at = i.address + i.size
            progressed = True
        if not progressed:
            break
    return out


_SRC_CACHE: dict[str, list[str]] = {}


def source_line(pc: int) -> dict | None:
    try:
        sal = gdb.find_pc_line(pc)
    except gdb.error:
        return None
    if sal.symtab is None or not sal.line:
        return None
    path = sal.symtab.fullname()
    lines = _SRC_CACHE.get(path)
    if lines is None:
        try:
            with open(path, errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        _SRC_CACHE[path] = lines
    text = lines[sal.line - 1].strip() if 0 < sal.line <= len(lines) else None
    return {"file": sal.symtab.filename, "line": sal.line, "text": text}


# --------------------------------------------------------------- telescope / stack


def telescope(addr: int, count: int = 16) -> list[dict]:
    require_stopped()
    width = ptrsize()
    reg_at: dict[int, list[str]] = {}
    for name in ("rsp", "rbp", "esp", "ebp", "sp", "fp"):
        try:
            v = pwndbg.aglib.regs.read_reg(name)
        except Exception:  # noqa: BLE001
            v = None
        if v is not None:
            reg_at.setdefault(v, [])
            if name not in reg_at[v]:
                reg_at[v].append(name)
    rows = []
    inf = gdb.selected_inferior()
    for k in range(count):
        a = addr + k * width
        try:
            value = int.from_bytes(inf.read_memory(a, width).tobytes(), "little")
        except gdb.MemoryError:
            rows.append({"index": k, "addr": hx(a), "value": None, "labels": reg_at.get(a, []), "text": "", "kind": "none"})
            continue
        chain = pwndbg.chain.get(value, limit=3) or [value]
        rows.append({
            "index": k,
            "addr": hx(a),
            "value": hx(value),
            "labels": reg_at.get(a, []),
            "chain": [hx(x) for x in chain],
            "text": chain_text(value, limit=2),
            "kind": kind_of_page(page_of(value)),
            "sym": symbol(value),
        })
    return rows


# --------------------------------------------------------------- memory


def read_mem(addr: int, size: int) -> bytes:
    require_stopped()
    return gdb.selected_inferior().read_memory(addr, size).tobytes()


def write_mem(addr: int, data: bytes) -> None:
    require_stopped()
    gdb.selected_inferior().write_memory(addr, data)


# --------------------------------------------------------------- maps, frames, breakpoints


def vmmap() -> list[dict]:
    import pwndbg.aglib.vmmap as vm

    return [
        {"start": hx(p.start), "end": hx(p.end), "perm": p.permstr, "objfile": p.objfile or "",
         "offset": hx(p.offset), "kind": kind_of_page(p)}
        for p in vm.get()
    ]


def backtrace(limit: int = 32) -> list[dict]:
    require_stopped()
    frames, f, level = [], gdb.newest_frame(), 0
    selected = gdb.selected_frame()
    while f is not None and level < limit:
        pc = f.pc()
        sal = f.find_sal()
        frames.append({
            "level": level, "pc": hx(pc), "sym": symbol(pc) or f.name(),
            "file": sal.symtab.filename if sal.symtab else None, "line": sal.line or None,
            "selected": f == selected,
        })
        try:
            f = f.older()
        except gdb.error:
            break
        level += 1
    return frames


def breakpoints(exclude: int | None = None) -> list[dict]:
    out = []
    for b in gdb.breakpoints():
        if exclude is not None and b.number == exclude:
            continue  # breakpoint_deleted fires while the breakpoint is still listed
        if not b.visible:
            continue  # internal (the payload checker's): not the user's
        addrs = []
        for loc in getattr(b, "locations", []) or []:
            if loc.address is not None:
                addrs.append(hx(loc.address))
        out.append({
            "number": b.number, "type": b.type, "enabled": b.enabled, "location": b.location,
            "expression": getattr(b, "expression", None), "condition": b.condition,
            "hits": b.hit_count, "temporary": b.temporary, "addrs": addrs,
        })
    return out


# ---------------------------------------------------------------------------- heap
# pwndbg's own chunk walk costs ~6 ms per chunk (seconds on a big heap); one bulk read plus a
# Python walk does 6,700 chunks in ~6 ms, so the chunk list is walked here.


def heap_page():
    import pwndbg.aglib.vmmap as vm

    for p in vm.get():
        if p.objfile == "[heap]":
            return p
    return None


def heap_bins() -> dict:
    """Bin contents from pwndbg (fast: ~40 ms regardless of heap size).

    Returns {"state": "uninitialized"} before the first malloc, instead of raising.
    Chunk addresses are normalized to chunk *headers* (tcache stores user pointers).
    """
    import pwndbg.aglib.heap.glibc as glibc

    require_stopped()
    if heap_page() is None:
        return {"state": "uninitialized"}
    h = glibc.get_allocator()
    two = 2 * ptrsize()
    out: dict = {"state": "ok", "bins": {}}
    try:
        kinds = [("tcache", h.tcachebins, two), ("fast", h.fastbins, 0), ("unsorted", h.unsortedbin, 0),
                 ("small", h.smallbins, 0), ("large", h.largebins, 0)]
        for name, fn, adjust in kinds:
            try:
                bins = fn()
            except Exception:  # noqa: BLE001 - e.g. tcache disabled
                bins = None
            if bins is None:
                continue
            rows = []
            for size, b in bins.bins.items():
                chain = [x for x in (b.fd_chain or []) if x]
                if not chain and not b.count:
                    continue
                rows.append({
                    "size": hx(size) if isinstance(size, int) else str(size),
                    "count": b.count if b.count is not None else len(chain),
                    "chunks": [hx(x - adjust) for x in chain],
                    "corrupted": bool(b.is_corrupted),
                })
            out["bins"][name] = rows
    except ValueError as e:  # mp_.sbrk_base unmapped: malloc never called
        return {"state": "uninitialized", "detail": str(e)}
    return out


def heap_chunks(offset: int = 0, limit: int = 400, bins: dict | None = None) -> dict:
    """Walk the main heap from one bulk read (6 ms for ~7k chunks; pwndbg's walk took 57 s)."""
    import struct

    require_stopped()
    page = heap_page()
    if page is None:
        return {"state": "uninitialized", "chunks": [], "total": 0}
    width = ptrsize()
    fmt = "<Q" if width == 8 else "<I"
    buf = read_mem(page.start, page.end - page.start)
    bins = bins if bins is not None else heap_bins()
    where: dict[str, str] = {}
    for name, rows in (bins.get("bins") or {}).items():
        for row in rows:
            for c in row["chunks"]:
                where.setdefault(c, name)
    chunks, off, warning = [], 0, None
    # glibc may place the first chunk after alignment padding; skip zero words.
    while off + 2 * width <= len(buf) and struct.unpack_from(fmt, buf, off + width)[0] == 0:
        off += 2 * width
    while off + 2 * width <= len(buf):
        raw = struct.unpack_from(fmt, buf, off + width)[0]
        size = raw & ~7
        if size < 2 * width or off + size > len(buf):
            if off + 2 * width < len(buf) and size != 0:
                warning = f"walk stopped at {hex(page.start + off)}: size {hex(raw)} looks corrupted"
            break
        nxt = off + size
        top = nxt >= len(buf) - 2 * width
        next_prev_inuse = bool(struct.unpack_from(fmt, buf, nxt + width)[0] & 1) if not top else True
        addr = hx(page.start + off)
        if top:
            status = "top"
        elif addr in where:
            status = where[addr]
        else:
            status = "used" if next_prev_inuse else "free"
        chunks.append({"addr": addr, "size": hx(size), "flags": raw & 7, "status": status})
        off = nxt
        if top:
            break
    return {"state": "ok", "heap": {"start": hx(page.start), "end": hx(page.end)},
            "total": len(chunks), "offset": offset, "chunks": chunks[offset:offset + limit],
            "warning": warning}


# --------------------------------------------------------------- frame & variables

import re as _re

_MEMOP = _re.compile(r"(?:(byte|word|dword|qword|xmmword|tbyte) ptr )?\[(rbp|rsp|ebp|esp) ([+-]) (0x[0-9a-f]+|\d+)\]")
_PTRSIZE = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "tbyte": 10, "xmmword": 16}
_R64 = {**{r: r for r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")},
        "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi",
        "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11"}
# Input functions: (buffer arg register, length arg register or None = unbounded)
_SINKS = {
    "read": ("rsi", "rdx"), "recv": ("rsi", "rdx"), "fread": ("rdi", None), "fgets": ("rdi", "rsi"),
    "gets": ("rdi", None), "strcpy": ("rdi", None), "strcat": ("rdi", None), "sprintf": ("rdi", None),
    "memcpy": ("rdi", "rdx"), "memmove": ("rdi", "rdx"), "strncpy": ("rdi", "rdx"), "snprintf": ("rdi", "rsi"),
    "scanf": ("rsi", None), "__isoc99_scanf": ("rsi", None), "__isoc23_scanf": ("rsi", None), "readline": (None, None),
}


def frame_regs() -> dict:
    """CFA and where the caller's rbp/rip were saved (`info frame`, which uses the CFI unwinder:
    works on binaries without debug info too)."""
    out = {"cfa": None, "saved": {}}
    try:
        text = gdb.execute("info frame", to_string=True)
    except gdb.error:
        return out
    m = _re.search(r"frame at (0x[0-9a-f]+)", text)
    if m:
        out["cfa"] = int(m.group(1), 16)
    sv = text.split("Saved registers:", 1)
    if len(sv) == 2:
        for reg, at in _re.findall(r"(\w+) at (0x[0-9a-f]+)", sv[1]):
            out["saved"][reg] = int(at, 16)
    return out


def _preview(addr: int, size: int) -> dict:
    n = max(1, min(size or 8, 16))
    try:
        data = read_mem(addr, n)
    except Exception:  # noqa: BLE001
        return {"hex": None, "ascii": None}
    return {"hex": data.hex(" "), "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in data)}


def _debug_vars(frame, pc: int) -> list[dict] | None:
    try:
        blk = frame.block()
    except RuntimeError:
        return None
    rows, seen = [], set()
    while blk is not None:
        for s in blk:
            if not (s.is_argument or s.is_variable) or s.name in seen:
                continue
            seen.add(s.name)
            try:
                v = s.value(frame)
                addr = int(v.address) if v.address is not None else None
                text = v.format_string(max_elements=24, repeat_threshold=8, styling=False)
            except Exception as e:  # noqa: BLE001
                addr, text = None, f"<{e}>"
            rows.append({
                "name": s.name, "kind": "arg" if s.is_argument else "local", "type": str(s.type),
                "size": s.type.sizeof, "addr": addr, "value": text[:200],
                "static": s.addr_class == gdb.SYMBOL_LOC_STATIC,
            })
        if blk.function is not None:
            break
        blk = blk.superblock
    return rows


def _infer_slots(listing: list[dict], pc: int, rbp: int, rsp: int) -> tuple[list[dict], list[dict]]:
    """Stack slots from [rbp-X]/[rsp+X] operands (no debug info), and input calls that write to them."""
    slots: dict[tuple[str, int], dict] = {}
    # Is our rbp already this function's frame? Before `mov rbp, rsp` it is still the caller's.
    setup = next((i for i in listing if i["mnemonic"] == "mov" and i["op_str"].replace(" ", "") == "rbp,rsp"), None)
    frame_rbp = rbp
    if setup is not None and pc <= int(setup["addr"], 16):
        pushed = any(i["mnemonic"] == "push" and i["op_str"] == "rbp" and int(i["addr"], 16) < pc for i in listing)
        frame_rbp = rsp if pushed else rsp - 8
    uses_rbp = setup is not None
    calls = []
    regs: dict[str, tuple] = {}
    for i in listing:
        ops = i["op_str"]
        for size, base, sign, off in _MEMOP.findall(ops):
            base = "rbp" if base in ("rbp", "ebp") else "rsp"
            if base == "rbp" and not uses_rbp:
                continue
            o = int(off, 0) * (-1 if sign == "-" else 1)
            if base == "rbp" and o >= 0:
                continue  # saved rbp / return address / caller's args
            slot = slots.setdefault((base, o), {"base": base, "off": o, "sizes": set(), "lea": False, "uses": 0})
            slot["uses"] += 1
            if i["mnemonic"] == "lea":
                slot["lea"] = True
            elif size:
                slot["sizes"].add(_PTRSIZE[size])
        # tiny register tracker for sink arguments: lea reg,[slot] / mov reg,imm / mov reg,reg
        mn, parts = i["mnemonic"], [p.strip() for p in ops.split(",", 1)]
        if len(parts) == 2 and parts[0] in _R64:
            dst = _R64[parts[0]]
            m = _MEMOP.search(parts[1])
            if mn == "lea" and m:
                b = "rbp" if m.group(2) in ("rbp", "ebp") else "rsp"
                regs[dst] = ("slot", b, int(m.group(4), 0) * (-1 if m.group(3) == "-" else 1))
            elif mn in ("mov", "movabs") and _re.fullmatch(r"0x[0-9a-f]+|\d+", parts[1]):
                regs[dst] = ("imm", int(parts[1], 0))
            elif mn == "mov" and parts[1] in _R64:
                regs[dst] = regs.get(_R64[parts[1]], ("?",))
            elif mn == "xor" and parts[1] == parts[0]:
                regs[dst] = ("imm", 0)
            else:
                regs[dst] = ("?",)
        if i["is_call"]:
            name = (symbol(int(i["target"], 16)) if i["target"] else "") or ""
            fn = name.split("@")[0].split("+")[0]
            if fn in _SINKS and _SINKS[fn][0]:
                buf_reg, len_reg = _SINKS[fn]
                buf = regs.get(buf_reg, ("?",))
                ln = regs.get(len_reg, ("?",)) if len_reg else None
                if buf[0] == "slot":
                    calls.append({"at": i["addr"], "fn": fn, "slot": (buf[1], buf[2]),
                                  "len": ln[1] if ln and ln[0] == "imm" else None, "unbounded": len_reg is None})
            regs = {}
    out = []
    ordered = sorted(slots.values(), key=lambda s: (s["base"], s["off"]))
    for k, s in enumerate(ordered):
        nxt = next((t["off"] for t in ordered[k + 1:] if t["base"] == s["base"]), 0 if s["base"] == "rbp" else None)
        gap = (nxt - s["off"]) if nxt is not None else None
        if s["lea"] or not s["sizes"]:
            size = gap if gap and gap > 0 else max(s["sizes"] or {8})
        else:
            size = max(s["sizes"])
        addr = (frame_rbp if s["base"] == "rbp" else rsp) + s["off"]
        name = f"var_{-s['off']:x}" if s["base"] == "rbp" else f"sp_{s['off']:x}"
        out.append({"name": name, "kind": "buffer" if s["lea"] else "local", "type": None, "size": size,
                    "addr": addr, "value": None, "base": s["base"], "off": s["off"], "uses": s["uses"]})
    return out, calls


def _frame_at(level: int):
    f = gdb.newest_frame()
    for _ in range(level):
        f = f.older() if f is not None else None
    if f is None:
        raise BridgeError(NO_PROCESS, f"no frame #{level}")
    return f


def _overflow_hints(vars_: list[dict], calls: list[dict]) -> list[dict]:
    by_slot = {(v.get("base"), v.get("off")): v for v in vars_}
    hints = []
    for c in calls:
        v = by_slot.get(c["slot"])
        if v is None:
            continue
        cap = v["size"] or 0
        n = c["len"]
        hint = {"at": c["at"], "fn": c["fn"], "var": v["name"], "var_size": cap, "len": n, "unbounded": c["unbounded"],
                "to_ret": v["to_ret"]}
        hint["overflow"] = bool(c["unbounded"] or (n is not None and n > cap))
        hint["reaches_ret"] = bool(v["to_ret"] is not None and (c["unbounded"] or (n is not None and n > v["to_ret"])))
        hints.append(hint)
    return hints


_RW = ("add", "sub", "inc", "dec", "and", "or", "xor", "not", "neg", "shl", "shr", "sar", "sal", "rol", "ror", "adc", "sbb", "xadd", "imul")
_RIPREL = _re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")


def _access(mnemonic: str, op_str: str, operand_start: int) -> str:
    """read / write / read+write / addr for a memory operand at op_str[operand_start:]."""
    m = mnemonic.lower()
    if m == "lea":
        return "addr"
    first = op_str.split(",", 1)[0]
    is_dst = operand_start < len(first) and "," in op_str
    if m.startswith(("cmp", "test", "ucomis", "comis", "bt")) or m.startswith("push"):
        return "read"
    if is_dst:
        if m.startswith(("mov", "set", "cmov", "stos", "pop", "cvt")) or m in ("movabs",):
            return "write"
        if m.startswith(_RW):
            return "read+write"
        return "write"
    if m.startswith(("inc", "dec", "not", "neg")) and "," not in op_str:
        return "read+write"
    if m.startswith("pop"):
        return "write"
    return "read"


def _use_row(i: dict, access: str) -> dict:
    a = int(i["addr"], 16)
    row = {"addr": i["addr"], "sym": i["sym"], "insn": f"{i['mnemonic']} {i['op_str']}".strip(), "access": access}
    src = source_line(a)
    if src:
        row["line"] = src["line"]
        row["text"] = src["text"]
    return row


def _attach_uses(vars_: list[dict], listing: list[dict], limit: int = 40) -> None:
    """For each rbp-relative variable: the instructions of its function that touch any of its bytes."""
    for v in vars_:
        if v.get("base") != "rbp" or v.get("off") is None:
            continue
        lo, hi = v["off"], v["off"] + max(1, v.get("size") or 1)
        uses = []
        for i in listing:
            for m in _MEMOP.finditer(i["op_str"]):
                if m.group(2) not in ("rbp", "ebp"):
                    continue
                o = int(m.group(4), 0) * (-1 if m.group(3) == "-" else 1)
                if lo <= o < hi:
                    uses.append(_use_row(i, _access(i["mnemonic"], i["op_str"], m.start())))
                    break
            if len(uses) >= limit:
                break
        v["uses"] = uses


def global_uses(listing: list[dict], limit: int = 40) -> dict[str, list[dict]]:
    """rip-relative references in `listing` to the binary's data symbols: {global start: uses}."""
    base = load_base()
    objs = [(o["start"] + base, o["start"] + base + max(1, o["size"] or 1), o) for o in _elf_tables()["objects"]]
    out: dict[str, list[dict]] = {}
    for i in listing:
        m = _RIPREL.search(i["op_str"])
        if not m:
            continue
        a = int(i["addr"], 16)
        target = a + i["size"] + int(m.group(2), 0) * (-1 if m.group(1) == "-" else 1)
        for lo, hi, o in objs:
            if lo <= target < hi:
                lst = out.setdefault(hx(lo), [])
                if len(lst) < limit:
                    lst.append(_use_row(i, _access(i["mnemonic"], i["op_str"], m.start())))
                break
    return out


def frame_view(level: int = 0) -> dict:
    """A live frame (0 = where pc is, 1 = its caller, …): its stack range, saved rbp/rip,
    variables with [start, end) ranges and their distance to the saved return address, plus
    input calls that can overflow them. Registers are that frame's own (unwound)."""
    require_stopped()
    frame = _frame_at(level)
    orig = gdb.selected_frame()
    try:
        frame.select()  # `info frame` (saved registers, CFA) describes the selected frame
        pc = int(frame.pc())
        try:
            rsp = int(frame.read_register("rsp")) & ptrmask()
            rbp = int(frame.read_register("rbp")) & ptrmask()
        except (gdb.error, ValueError):
            rsp, rbp = int(sp()), 0
        fr = frame_regs()
    finally:
        try:
            orig.select()
        except gdb.error:
            pass
    ret = fr["saved"].get("rip")
    # A caller's pc is the return address, just past its call: look up the function before it.
    bounds = function_bounds(pc - 1 if level else pc)
    debug = _debug_vars(frame, pc)
    calls: list[dict] = []
    if debug is not None:
        vars_ = debug
        source = "debug info"
    else:
        listing = function_listing(int(bounds["start"], 16), int(bounds["end"], 16), 3000) if bounds else []
        vars_, calls = _infer_slots(listing, pc, rbp, rsp) if listing else ([], [])
        source = "inferred from disassembly" if listing else "no function bounds"
    listing_all = function_listing(int(bounds["start"], 16), int(bounds["end"], 16), 3000) if bounds else []
    has_fp = any(i["mnemonic"] == "mov" and i["op_str"].replace(" ", "") == "rbp,rsp" for i in listing_all)
    for v in vars_:
        if debug is not None and has_fp and isinstance(v.get("addr"), int) and rbp and not v.get("static"):
            v["base"], v["off"] = "rbp", v["addr"] - rbp  # where the code addresses it: [rbp ± off]
    _attach_uses(vars_, listing_all)
    for v in vars_:
        a = v.get("addr")
        v["end"] = a + (v["size"] or 0) if a is not None else None
        v["to_ret"] = (ret - a) if (ret is not None and a is not None and a <= ret) else None
        v["region"] = kind_of_page(page_of(a)) if a is not None else "register"
        if v.get("value") is None and a is not None:
            v["preview"] = _preview(a, v["size"] or 8)
    hints = _overflow_hints(vars_, calls)
    for v in vars_:
        for k in ("addr", "end"):
            v[k] = hx(v[k]) if isinstance(v.get(k), int) else v.get(k)
    stack_lo = rsp
    stack_hi = fr["cfa"] or (rbp + 16 if rbp else rsp)
    return {
        "kind": "live", "level": level,
        "function": bounds["name"] if bounds else symbol(pc),
        "pc": hx(pc), "rsp": hx(rsp), "rbp": hx(rbp), "cfa": hx(fr["cfa"]),
        "saved_rip": hx(ret), "saved_rbp": hx(fr["saved"].get("rbp")),
        "ret_value": hx(int.from_bytes(read_mem(ret, ptrsize()), "little")) if ret else None,
        "frame": {"start": hx(stack_lo), "end": hx(stack_hi), "size": stack_hi - stack_lo},
        "source": source, "vars": sorted(vars_, key=lambda v: int(v["addr"], 16) if v.get("addr") else 0, reverse=True),
        "overflows": hints, "global_uses": global_uses(listing_all),
    }


def _scope_offsets(start: int) -> dict[str, dict]:
    """name -> {"off": rbp-relative offset, "size"} from `info scope` (DW_OP_fbreg is relative to the
    frame base, which for gcc/clang on x86-64 is the CFA = rbp + 16 after the prologue)."""
    import re as _r

    try:
        text = gdb.execute(f"info scope *{start:#x}", to_string=True)
    except gdb.error:
        return {}
    out = {}
    for m in _r.finditer(r"Symbol (\S+) is (.*?), length (\d+)\.", text, _r.S):
        name, how, size = m.group(1), m.group(2), int(m.group(3))
        fb = _r.search(r"DW_OP_fbreg (-?\d+)", how)
        rb = _r.search(r"frame base reg \$rbp offset (-?\d+)\+(-?\d+)", how)
        static = _r.search(r"static storage at address (0x[0-9a-f]+)", how)
        if fb:
            out[name] = {"off": 16 + int(fb.group(1)), "size": size}
        elif rb:
            out[name] = {"off": int(rb.group(1)) + int(rb.group(2)), "size": size}
        elif static:
            out[name] = {"static": int(static.group(1), 16), "size": size}
        else:
            out[name] = {"size": size, "register": True}
    return out


def static_layout(expr: str) -> dict:
    """The stack layout of any function, running or not: offsets from rbp, sizes, distance to the
    saved return address (at rbp+8), and overflow hints. If the function is on the stack right
    now, its live frame is returned instead (real addresses and values)."""
    addr = resolve(expr)
    bounds = function_bounds(addr)
    start = int(bounds["start"], 16) if bounds else addr
    if inferior_state() == "stopped":
        f, level = gdb.newest_frame(), 0
        while f is not None and level < 64:
            b = function_bounds(int(f.pc()) - (1 if level else 0))
            if b and int(b["start"], 16) == start:
                return {**frame_view(level), "note": f"{b['name']} is on the stack (frame #{level}): live values"}
            try:
                f = f.older()
            except gdb.error:
                break
            level += 1
    name = (bounds or {}).get("name") or symbol(start) or hx(start)
    vars_: list[dict] = []
    calls: list[dict] = []
    source = "no function bounds"
    blk = None
    try:
        blk = gdb.block_for_pc(start)
        while blk is not None and blk.function is None:
            blk = blk.superblock
    except RuntimeError:
        blk = None
    if blk is not None:
        offs = _scope_offsets(start)
        for sym in blk:
            if not (sym.is_argument or sym.is_variable):
                continue
            o = offs.get(sym.name, {})
            v = {"name": sym.name, "kind": "arg" if sym.is_argument else "local", "type": str(sym.type),
                 "size": o.get("size", sym.type.sizeof), "addr": None, "end": None, "value": None,
                 "region": "stack", "static": "static" in o}
            if "off" in o:
                v.update(base="rbp", off=o["off"], to_ret=8 - o["off"] if o["off"] < 8 else None)
            elif "static" in o:
                v.update(addr=hx(o["static"]), end=hx(o["static"] + o["size"]), region="data", to_ret=None)
            else:
                v.update(region="register", to_ret=None)
            vars_.append(v)
        source = "debug info (static layout)"
    else:
        listing = function_listing(start, int(bounds["end"], 16), 3000) if bounds else []
        if listing:
            # pc past the prologue and rbp = 0: slot "addresses" are then just their rbp offsets
            vars_, calls = _infer_slots(listing, int(bounds["end"], 16), 0, 0)
            for v in vars_:
                v["addr"] = v["end"] = None
                v["region"] = "stack"
                v["to_ret"] = 8 - v["off"] if v.get("base") == "rbp" and v["off"] < 8 else None
            source = "inferred from disassembly (static layout)"
    listing_all = function_listing(start, int(bounds["end"], 16), 3000) if bounds else []
    _attach_uses(vars_, listing_all)
    hints = _overflow_hints(vars_, calls)
    vars_.sort(key=lambda v: (v.get("off") is None, -(v.get("off") or 0)))
    return {
        "kind": "static", "level": None, "function": name, "pc": hx(start), "rsp": None, "rbp": None, "cfa": None,
        "saved_rip": None, "saved_rbp": None, "ret_value": None, "frame": None,
        "source": source, "vars": vars_, "overflows": hints, "global_uses": global_uses(listing_all),
        "note": f"{name} isn't running: offsets from rbp, no values",
    }


def globals_view(limit: int = 400) -> dict:
    """The main binary's data symbols with their section and [start, end) range."""
    base = load_base()
    t = _elf_tables()
    alive = inferior_state() == "stopped"
    rows = []
    for o in t["objects"][:limit]:
        a = o["start"] + base
        row = {"name": o["name"], "addr": hx(a), "end": hx(a + (o["size"] or 0)), "size": o["size"],
               "section": o["section"], "crt": o["name"].startswith("_") or "." in o["name"]}
        if alive:
            row["preview"] = _preview(a, o["size"] or 8)
            if o["size"] == ptrsize():
                try:
                    row["chain"] = chain_text(int.from_bytes(read_mem(a, ptrsize()), "little"))
                except Exception:  # noqa: BLE001
                    pass
        rows.append(row)
    secs = [{"name": s["name"], "start": hx(s["start"] + base), "end": hx(s["end"] + base), "size": s["end"] - s["start"]}
            for s in t["sections"] if s["name"] in (".data", ".bss", ".rodata", ".got", ".got.plt", ".text", ".plt", ".plt.sec")]
    return {"vars": rows, "sections": secs}


# --------------------------------------------------------------- control-flow graph

_NORETURN = {"exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail", "err", "errx", "verr", "verrx",
             "__libc_fatal", "__fortify_fail", "pthread_exit", "longjmp", "siglongjmp", "__cxa_throw", "quick_exit"}


def _branch_kind(mnemonic: str) -> str:
    m = mnemonic.lower()
    if m.startswith("ret") or m in ("iret", "iretq", "sysret", "hlt", "ud2", "int3"):
        return "end"
    if m == "jmp" or m.startswith("jmp"):
        return "jmp"
    if m.startswith("j") or m.startswith("loop") or m in ("jecxz", "jrcxz"):
        return "jcc"
    if m.startswith("call"):
        return "call"
    return "other"


def control_flow_graph(start: int, limit: int = 2000) -> dict:
    """Basic blocks of the function at `start`, found by recursive descent (follows branch
    targets: works on stripped code and isn't fooled by data between functions).

    Edges: kind 'true' (conditional jump taken), 'false' (its fall-through), 'jump' (jmp),
    'fall' (straight into the next block); back=True when it goes up (a loop).
    """
    import pwndbg.aglib.disasm.disassembly as dis

    bounds = function_bounds(start)
    lo, hi = (int(bounds["start"], 16), int(bounds["end"], 16)) if bounds else (None, None)
    if bounds and not (lo <= start < hi):
        lo = hi = None
    page = page_of(start)
    home = (bounds["name"] if bounds else None) or (symbol(start) or "").split("+")[0] or None

    def inside(a: int | None) -> bool:
        if a is None:
            return False
        if lo is not None:
            return lo <= a < hi
        p = page_of(a)
        if p is None or page is None or p.objfile != page.objfile or not p.execute:
            return False
        name = (symbol(a) or "").split("+")[0]
        return not name or not home or name == home  # another named function = a tail call, not ours

    insns: dict[int, dict] = {}
    kinds: dict[int, str] = {}
    targets: set[int] = {start}
    work = [start]
    truncated = False
    while work:
        cur = work.pop()
        while cur not in insns:
            if len(insns) >= limit:
                truncated = True
                break
            chunk, _, _ = dis.near(cur, 24, 0, linear=True)
            chunk = [i for i in chunk if i.address >= cur]
            if not chunk:
                break
            stop = False
            for i in chunk:
                if i.address != cur or i.address in insns or (cur != start and not inside(i.address)):
                    stop = i.address in insns or not inside(i.address)
                    break
                d = insn_dict(i)
                k = _branch_kind(i.mnemonic)
                tgt = int(d["target"], 16) if d["target"] else None
                if k == "call" and (d.get("target_sym") or "").split("@")[0] in _NORETURN:
                    k = "noreturn"
                insns[i.address] = d
                kinds[i.address] = k
                cur = i.address + i.size
                if k in ("jcc", "jmp"):
                    if tgt is not None and inside(tgt):
                        targets.add(tgt)
                        work.append(tgt)
                    elif tgt is None:
                        d["indirect"] = True
                if k in ("jmp", "end", "noreturn"):
                    stop = True
                    break
            if stop or truncated:
                break
        if truncated:
            break

    # Split into blocks: a block starts at a branch target or after a branch, ends at a branch.
    addrs = sorted(insns)
    leaders = set(targets) | {start}
    for a in addrs:
        if kinds[a] in ("jcc", "jmp", "end", "noreturn"):
            leaders.add(a + insns[a]["size"])
    blocks, edges = [], []
    cur_block: list[int] = []

    def close(nxt: int | None):
        if not cur_block:
            return
        first, last = cur_block[0], cur_block[-1]
        k = kinds[last]
        d = insns[last]
        tgt = int(d["target"], 16) if d["target"] else None
        bid = hx(first)
        blocks.append({"id": bid, "start": hx(first), "end": hx(last + d["size"]), "insns": [insns[a] for a in cur_block],
                       "kind": k, "indirect": bool(d.get("indirect"))})
        fall = last + d["size"]
        if k == "jcc":
            if tgt in insns:
                edges.append({"from": bid, "to": hx(tgt), "kind": "true", "back": tgt <= first})
            if fall in insns:
                edges.append({"from": bid, "to": hx(fall), "kind": "false", "back": False})
        elif k == "jmp":
            if tgt in insns:
                edges.append({"from": bid, "to": hx(tgt), "kind": "jump", "back": tgt <= first})
        elif k not in ("end", "noreturn") and nxt is not None and nxt == fall:
            edges.append({"from": bid, "to": hx(fall), "kind": "fall", "back": False})

    prev_end = None
    for a in addrs:
        if cur_block and (a in leaders or a != prev_end):
            close(a)
            cur_block = []
        cur_block.append(a)
        prev_end = a + insns[a]["size"]
        if kinds[a] in ("jcc", "jmp", "end", "noreturn"):
            close(None)
            cur_block = []
    close(None)
    return {
        "func": bounds or {"name": home, "start": hx(start), "end": None, "from": "descent"},
        "entry": hx(start), "blocks": blocks, "edges": edges, "truncated": truncated,
        "insn_count": len(insns),
    }
