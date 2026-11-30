"""Decompiler: pseudo-C for the function at pc (or one you name), via radare2's r2ghidra (`pdgo`:
each line with its address), falling back to r2's own pseudo-code (`pdc`). The module is loaded at
its real base (-B), so addresses match the running process; the line containing pc is marked.
Cached per (file, base, function)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

_CACHE: dict = {}
_ENGINE: dict = {}


def r2() -> str | None:
    return shutil.which("r2") or shutil.which("radare2")


def engine() -> str | None:
    """'r2ghidra' when its pdg command exists, else 'pdc' (r2's pseudo-code), else None."""
    exe = r2()
    if exe is None:
        return None
    if "e" not in _ENGINE:
        try:
            out = subprocess.run([exe, "-q", "-c", "Lc", "--"], capture_output=True, text=True, timeout=20).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        _ENGINE["e"] = "r2ghidra" if "r2ghidra" in out or "pdg" in out else "pdc"
    return _ENGINE["e"]


def _module_of(addr: int) -> tuple[str, int]:
    """(file, load base) of the module containing addr."""
    import pwndbg.aglib.vmmap as vm

    page = api.page_of(addr)
    if page is None or not page.objfile or page.objfile.startswith("["):
        raise BridgeError(GDB_ERROR, "no file is mapped at that address")
    base = min(p.start for p in vm.get() if p.objfile == page.objfile)
    return page.objfile, base


_ADDR_LINE = re.compile(r"^\s*(0x[0-9a-fA-F]+)?\s*\|(.*)$")


def _clean(s: str) -> str:
    s = s.replace("sym.imp.", "").replace("dbg.", "")
    return re.sub(r"\bsym\.", "", s)


def decompile(path: str, base: int, start: int) -> dict:
    key = (path, os.path.getmtime(path), base, start)
    if key in _CACHE:
        return _CACHE[key]
    exe, eng = r2(), engine()
    if exe is None:
        raise BridgeError(GDB_ERROR, "radare2 isn't installed (pacman -S radare2; r2pm -ci r2ghidra for better output)")
    cmd = f"s {start:#x}; af; " + ("pdgj" if eng == "r2ghidra" else "pdc")
    argv = [exe, "-q", "-e", "bin.cache=true", "-e", "scr.color=0", "-e", "scr.utf8=false", "-e", "anal.jmp.tbl=true"]
    pie = api.elf_info(path).get("pie") if hasattr(api, "elf_info") else True
    if pie or "lib" in os.path.basename(path):
        argv += ["-B", hex(base)]
    try:
        r = subprocess.run([*argv, "-c", cmd, path], capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        raise BridgeError(GDB_ERROR, "the decompiler took too long on this function") from None
    lines = []
    if eng == "r2ghidra":
        # pdgj: the code, plus each token's address; a line's addresses are its tokens' addresses.
        import bisect
        import json

        try:
            d = json.loads(r.stdout[r.stdout.find("{"):])
        except ValueError:
            d = {"code": "", "annotations": []}
        code = d.get("code", "")
        starts = [0]
        for ln in code.split("\n"):
            starts.append(starts[-1] + len(ln) + 1)
        per: dict[int, set] = {}
        for an in d.get("annotations", []):
            if an.get("type") == "offset":
                per.setdefault(bisect.bisect_right(starts, an["start"]) - 1, set()).add(an["offset"])
        for i, ln in enumerate(code.split("\n")):
            addrs = sorted(per.get(i, ()))
            lines.append({"addr": api.hx(addrs[0]) if addrs else None, "addrs": [api.hx(x) for x in addrs], "text": _clean(ln)})
    else:
        for raw in r.stdout.splitlines():
            m = re.search(r"//\s*(0x[0-9a-f]+)", raw)
            a0 = api.hx(int(m.group(1), 16)) if m else None
            lines.append({"addr": a0, "addrs": [a0] if a0 else [], "text": _clean(re.sub(r"\s*//\s*0x[0-9a-f]+.*$", "", raw))})
    while lines and not lines[0]["text"].strip():
        lines.pop(0)
    if not lines:
        err = (r.stderr or "").strip().splitlines()
        raise BridgeError(GDB_ERROR, f"no output from the decompiler{': ' + err[-1] if err else ''}")
    out = {"engine": eng, "lines": lines}
    _CACHE[key] = out
    if len(_CACHE) > 64:
        _CACHE.pop(next(iter(_CACHE)))
    return out


@rpc("decomp.function")
def decomp_function(params: dict) -> dict:
    """{at?: address/expression (default pc), func?: name} → pseudo-C lines [{addr, text}] and the
    line containing `at`."""
    api.require_stopped() if not params.get("func") else None
    expr = params.get("func") or params.get("at") or "$pc"
    try:
        at = int(gdb.parse_and_eval(str(expr) if not params.get("func") else f"(long)&{params['func']}" if not str(params["func"]).startswith("0x") else str(params["func"]))) & api.ptrmask()
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, f"{expr}: {str(e).splitlines()[0]}") from None
    bounds = api.function_bounds(at)
    start = int(bounds["start"], 16) if bounds else at
    path, base = _module_of(at)
    out = decompile(path, base, start)
    cur = None
    if not params.get("func"):
        # The statement pc is in: its anchoring operation (a call, a store) comes after the
        # instructions that prepare it, so the line owning the first address at or after pc.
        after = [(int(a, 16), i) for i, ln in enumerate(out["lines"]) for a in ln["addrs"] if int(a, 16) >= at]
        before = [(int(a, 16), i) for i, ln in enumerate(out["lines"]) for a in ln["addrs"] if int(a, 16) <= at]
        end = int(bounds["end"], 16) if bounds else None
        if after and (end is None or min(after)[0] < end):
            cur = min(after)[1]
        elif before:
            cur = max(before)[1]
    return {"func": api.symbol(start) or api.hx(start), "start": api.hx(start), "file": path, "engine": out["engine"],
            "lines": out["lines"], "current": cur, "at": api.hx(at)}
