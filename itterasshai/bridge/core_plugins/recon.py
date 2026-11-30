"""Recon and leak arithmetic: checksec, the GOT, libc offsets and base, ROP gadgets.

checksec and libc offsets are read from the ELF files with elftools (works before `run`).
Gadgets come from ROPgadget (run once per file, cached) and are filtered here.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.core_plugins import session
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import StopContext, on_stop, rpc

# ---------------------------------------------------------------- checksec


def checksec(path: str) -> dict:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as f:
        ef = ELFFile(f)
        segs = [s for s in ef.iter_segments()]
        types = {s["p_type"] for s in segs}
        stack = next((s for s in segs if s["p_type"] == "PT_GNU_STACK"), None)
        dyn_tags: dict[str, list] = {}
        for sec in ef.iter_sections():
            if isinstance(sec, DynamicSection):
                for t in sec.iter_tags():
                    dyn_tags.setdefault(t.entry.d_tag, []).append(t)
        names = set()
        for tab in (".dynsym", ".symtab"):
            st = ef.get_section_by_name(tab)
            if st is not None:
                names.update(s.name for s in st.iter_symbols() if s.name)
        flags = sum(t.entry.d_val for t in dyn_tags.get("DT_FLAGS", []))
        flags1 = sum(t.entry.d_val for t in dyn_tags.get("DT_FLAGS_1", []))
        bind_now = "DT_BIND_NOW" in dyn_tags or flags & 0x8 or flags1 & 0x1
        relro = "full" if "PT_GNU_RELRO" in types and bind_now else "partial" if "PT_GNU_RELRO" in types else "none"
        is_dyn = ef.header["e_type"] == "ET_DYN"
        pie = is_dyn and ("PT_INTERP" in types or bool(flags1 & 0x08000000))
        static = "PT_INTERP" not in types and "PT_DYNAMIC" not in types
        rpath = [t.rpath for t in dyn_tags.get("DT_RPATH", [])] + [t.runpath for t in dyn_tags.get("DT_RUNPATH", [])]
        fortified = sorted(n for n in names if n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail")
        return {
            "path": path, "arch": ef.get_machine_arch(), "bits": ef.elfclass,
            "relro": relro,
            "canary": "__stack_chk_fail" in names or "__stack_chk_guard" in names,
            "nx": bool(stack) and not (stack["p_flags"] & 1),
            "pie": pie, "static": static,
            "stripped": ef.get_section_by_name(".symtab") is None,
            "fortify": fortified[:12], "rpath": rpath,
        }


@rpc("bin.checksec", main_thread=False)
def bin_checksec(params: dict) -> dict:
    path = params.get("path") or session.TARGET
    if not path:
        raise BridgeError(GDB_ERROR, "no binary loaded")
    return checksec(path)


# ---------------------------------------------------------------- GOT


def _relocs(path: str) -> list[dict]:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    out = []
    with open(path, "rb") as f:
        ef = ELFFile(f)
        for sec in ef.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            symtab = ef.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                kind = r["r_info_type"]
                # x86-64: 6 GLOB_DAT, 7 JUMP_SLOT; i386: 6 GLOB_DAT, 7 JMP_SLOT
                if kind not in (6, 7) or not r["r_info_sym"]:
                    continue
                name = symtab.get_symbol(r["r_info_sym"]).name
                out.append({"name": name, "slot": r["r_offset"], "kind": "jump" if kind == 7 else "data"})
    return sorted(out, key=lambda x: x["slot"])


def got_view() -> dict:
    path = session.TARGET or api.progfile()
    base = api.load_base()
    alive = api.inferior_state() == "stopped"
    secs = {s["name"]: s for s in api._elf_tables()["sections"]}
    plt_ranges = [(s["start"] + base, s["end"] + base) for n, s in secs.items() if n.startswith(".plt")]
    rows = []
    for r in _relocs(path):
        slot = r["slot"] + base
        row = {"name": r["name"], "slot": api.hx(slot), "kind": r["kind"], "value": None, "target": None, "state": "unknown",
               "writable": None}
        if alive:
            try:
                val = int.from_bytes(api.read_mem(slot, api.ptrsize()), "little")
                row["value"] = api.hx(val)
                row["target"] = api.symbol(val)
                lazy = any(lo <= val < hi for lo, hi in plt_ranges)
                p = api.page_of(val)
                row["state"] = "null" if val == 0 else "lazy" if lazy else "resolved" if p is not None else "unmapped"
                sp = api.page_of(slot)
                row["writable"] = bool(sp and sp.write)
                if p is not None and not lazy:
                    row["lib"] = os.path.basename(p.objfile or "")
            except Exception:  # noqa: BLE001
                pass
        rows.append(row)
    pie = bool(api.elf_info(path).get("pie")) if path else False
    return {"path": path, "relro": checksec(path)["relro"] if path else None, "entries": rows,
            "pie": pie, "base": api.hx(base) if pie and base else None}


@on_stop("got", order=70, budget_ms=60, lazy=True)
def got_slice(ctx: StopContext) -> dict:
    return got_view()


@rpc("got.list")
def got_list(params: dict) -> dict:
    return got_view()


# ---------------------------------------------------------------- libc

COMMON = ["system", "execve", "puts", "printf", "read", "write", "open", "gets", "fgets", "__libc_start_main",
          "setvbuf", "exit", "__free_hook", "__malloc_hook", "environ", "_IO_2_1_stdout_", "_IO_2_1_stdin_", "malloc", "free"]


def loaded_libc() -> tuple[str | None, int | None]:
    """The running process's libc and its base (lowest mapping), or (None, None)."""
    if api.inferior_state() == "none":
        return None, None
    import pwndbg.aglib.vmmap as vm

    best: tuple[str | None, int | None] = (None, None)
    for p in vm.get():
        name = os.path.basename(p.objfile or "")
        if re.fullmatch(r"libc(\.so\.\d+|-[\d.]+\.so)", name):
            if best[1] is None or p.start < best[1]:
                best = (p.objfile, p.start)
    return best


def _bundled_libcs() -> list[str]:
    """libc files shipped next to the challenge (libc.so.6, libc-2.31.so, …)."""
    target = session.TARGET or api.progfile()
    if not target:
        return []
    d = os.path.dirname(os.path.abspath(target))
    try:
        return sorted(os.path.join(d, n) for n in os.listdir(d) if re.fullmatch(r"libc(\.so(\.\d+)?|-[\d.]+\.so)", n))
    except OSError:
        return []


_SYMS: dict = {}


def libc_symbols(path: str) -> dict:
    """{name: offset} for every exported symbol, plus '/bin/sh' (cached per file)."""
    from elftools.elf.elffile import ELFFile

    key = (path, os.path.getmtime(path))
    if key in _SYMS:
        return _SYMS[key]
    syms: dict[str, int] = {}
    with open(path, "rb") as f:
        ef = ELFFile(f)
        for tab in (".dynsym", ".symtab"):
            st = ef.get_section_by_name(tab)
            if st is None:
                continue
            for s in st.iter_symbols():
                if s.name and s["st_value"] and s["st_shndx"] != "SHN_UNDEF":
                    syms.setdefault(s.name.split("@")[0], s["st_value"])
        f.seek(0)
        blob = f.read()
        i = blob.find(b"/bin/sh\x00")
        if i >= 0:
            for seg in ef.iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_offset"] <= i < seg["p_offset"] + seg["p_filesz"]:
                    syms["/bin/sh"] = i - seg["p_offset"] + seg["p_vaddr"]
                    break
    _SYMS.clear()
    _SYMS[key] = syms
    return syms


@rpc("libc.info")
def libc_info(params: dict) -> dict:
    path, base = loaded_libc()
    choices = ([path] if path else []) + [p for p in _bundled_libcs() if p != path]
    use = params.get("path") or path or (choices[0] if choices else None)
    if not use:
        return {"path": None, "loaded": None, "base": None, "choices": [], "symbols": {}}
    syms = libc_symbols(use)
    same = path is not None and os.path.realpath(use) == os.path.realpath(path)
    return {
        "path": use, "loaded": path, "base": api.hx(base) if same else None, "choices": choices,
        "symbols": {n: api.hx(syms[n]) for n in COMMON + ["/bin/sh"] if n in syms},
    }


@rpc("libc.lookup", main_thread=False)
def libc_lookup(params: dict) -> dict:
    """{path, names: [...]} → {name: offset|null}; {path, prefix} → matching names (for autocomplete)."""
    syms = libc_symbols(params["path"])
    if params.get("prefix") is not None:
        pre = str(params["prefix"])
        hits = sorted((n for n in syms if n.startswith(pre)), key=len)[:30]
        return {"names": hits}
    return {"offsets": {n: api.hx(syms[n]) if n in syms else None for n in params.get("names", [])}}


# ---------------------------------------------------------------- gadgets (ROPgadget)

_GADGETS: dict = {}
_GLOCK = threading.Lock()
_INFLIGHT: dict = {}  # key -> Lock: one ROPgadget run per file, later searches wait for it


def _gadgets(path: str) -> list[tuple[int, str]]:
    key = (os.path.realpath(path), os.path.getmtime(path))
    with _GLOCK:
        if key in _GADGETS:
            return _GADGETS[key]
        lock = _INFLIGHT.setdefault(key, threading.Lock())
    with lock:
        with _GLOCK:
            if key in _GADGETS:
                return _GADGETS[key]
        return _scan(path, key)


def _scan(path: str, key) -> list[tuple[int, str]]:
    exe = shutil.which("ROPgadget")
    if exe is None:
        raise BridgeError(GDB_ERROR, "ROPgadget is not installed (pacman -S ropgadget, or pip install ropgadget)")
    out = subprocess.run([exe, "--binary", path, "--nojop", "--nosys"], capture_output=True, text=True, timeout=120).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"^0x([0-9a-f]+) : (.+)$", line)
        if m:
            rows.append((int(m.group(1), 16), m.group(2).strip()))
    with _GLOCK:
        if len(_GADGETS) > 4:
            _GADGETS.clear()
        _GADGETS[key] = rows
    return rows


def _norm(s: str) -> str:
    return re.sub(r"\s*;\s*", " ; ", re.sub(r"\s+", " ", s.strip().lower()))


@rpc("gadgets.search", main_thread=False)
def gadgets_search(params: dict) -> dict:
    """{path, query, limit?} → gadgets whose text contains every `;`-separated part of the query
    in order (`pop rdi ; ret`, `pop rdi`, `syscall`). Shortest first. Offsets are file addresses:
    the UI adds the load base."""
    path = params["path"]
    q = _norm(str(params.get("query", "")))
    parts = [p.strip() for p in q.split(";") if p.strip()]
    limit = max(1, min(int(params.get("limit", 200)), 2000))
    rows = _gadgets(path)
    hits = []
    for addr, text in rows:
        t = _norm(text)
        pos, ok = 0, True
        for p in parts:
            i = t.find(p, pos)
            if i < 0:
                ok = False
                break
            pos = i + len(p)
        if ok:
            exact = t == q or t == q + " ; ret"
            hits.append((0 if exact else 1, t.count(";"), len(t), addr, text))
    hits.sort()
    return {"total": len(rows), "matches": len(hits),
            "gadgets": [{"addr": api.hx(a), "text": txt} for *_, a, txt in hits[:limit]]}


@rpc("bin.targets")
def bin_targets(params: dict) -> dict:
    """Files worth searching (the binary, the loaded or bundled libc) with their load bases."""
    target = session.TARGET or api.progfile()
    libc, libc_base = loaded_libc()
    out = []
    if target:
        info = api.elf_info(target)
        base = api.load_base()
        # PIE before `run`: the base isn't known yet (null), so the UI shows offsets.
        out.append({"label": os.path.basename(target), "path": target, "kind": "exe",
                    "base": (api.hx(base) if base else None) if info.get("pie") else "0x0", "pie": bool(info.get("pie"))})
    if libc:
        out.append({"label": os.path.basename(libc), "path": libc, "kind": "libc", "base": api.hx(libc_base), "pie": True})
    for p in _bundled_libcs():
        if not libc or os.path.realpath(p) != os.path.realpath(libc):
            out.append({"label": os.path.basename(p) + " (bundled)", "path": p, "kind": "libc", "base": None, "pie": True})
    return {"targets": out}
