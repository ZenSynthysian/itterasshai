"""Arrays and structs: the Inspect window's value trees, and your own C types for binaries
without debug info.

Your types: real C definitions (structs, unions, typedefs, enums, bitfields, nested, arrays) are
compiled with gcc into a small object that has only debug info, then loaded into GDB with
add-symbol-file. GDB then knows them like the binary's own types: `*(struct item *)0x4052a0`,
`struct item[8]` at an address, and the Linked-list viewer's typed mode all work on stripped
binaries. `-fno-eliminate-unused-debug-types` emits the types without any variables, so no
symbols appear at address 0.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

STATE: dict = {"dir": None, "loaded": None, "n": 0, "source": "", "names": []}

_DECL = re.compile(r"\b(struct|union|enum)\s+([A-Za-z_]\w*)\s*\{|typedef\b[^;{]*?(?:\{[^}]*\}[^;]*?)?\b([A-Za-z_]\w*)\s*;", re.S)


def _workdir() -> str:
    if STATE["dir"] is None:
        STATE["dir"] = tempfile.mkdtemp(prefix="itterasshai-types-")
    return STATE["dir"]


def _names(source: str) -> list[str]:
    out = []
    for m in _DECL.finditer(source):
        out.append(f"{m.group(1)} {m.group(2)}" if m.group(1) else m.group(3))
    return sorted(set(out))


@rpc("types.define")
def types_define(params: dict) -> dict:
    """{source}: compile your C type definitions and load them into GDB (replacing the previous set)."""
    source = str(params.get("source", ""))
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if cc is None:
        raise BridgeError(GDB_ERROR, "no C compiler (gcc/cc/clang) found to build your types")
    old = STATE["loaded"]
    if old:
        try:
            gdb.execute(f"remove-symbol-file {old}", to_string=True)
        except gdb.error:
            pass
        STATE["loaded"] = None
    STATE["source"], STATE["names"] = source, []
    if not source.strip():
        return {"ok": True, "types": [], "errors": []}
    STATE["n"] += 1
    d = _workdir()
    src = os.path.join(d, f"types_{STATE['n']}.c")
    obj = os.path.join(d, f"types_{STATE['n']}.o")
    with open(src, "w") as f:
        f.write("#include <stdint.h>\n#include <stddef.h>\n#line 1 \"types.c\"\n" + source + "\n")
    bits = "-m32" if api.ptrsize() == 4 else "-m64"
    r = subprocess.run([cc, "-g", "-c", "-O0", "-fno-eliminate-unused-debug-types", bits, "-x", "c", "-o", obj, src],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        errors = []
        for m in re.finditer(r"types\.c:(\d+):(\d+): (error|warning): (.*)", r.stderr):
            errors.append({"line": int(m.group(1)), "col": int(m.group(2)), "severity": m.group(3), "message": m.group(4)})
        return {"ok": False, "types": [], "errors": errors or [{"line": 1, "col": 1, "severity": "error", "message": r.stderr.strip()[-400:]}]}
    confirm = gdb.parameter("confirm")
    try:
        gdb.execute("set confirm off", to_string=True)
        gdb.execute(f"add-symbol-file {obj} -readnow", to_string=True)
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, f"GDB couldn't load the types: {e}") from None
    finally:
        gdb.execute(f"set confirm {'on' if confirm else 'off'}", to_string=True)
    STATE["loaded"] = obj
    STATE["names"] = _names(source)
    return {"ok": True, "types": STATE["names"], "errors": []}


@rpc("types.list", main_thread=False)
def types_list(params: dict) -> dict:
    return {"source": STATE["source"], "types": STATE["names"]}


# ---------------------------------------------------------------- value trees

_ARR = re.compile(r"^(.+?)\s*\[(\d+)\]$")


def _typed_expr(expr: str, as_type: str | None) -> str:
    """`expr` viewed as `as_type`: `T[N]` → `*(T (*)[N])(expr)`, `T` → `*(T *)(expr)`."""
    if not as_type:
        return expr
    t = as_type.strip()
    m = _ARR.match(t)
    return f"*({m.group(1)} (*)[{m.group(2)}])({expr})" if m else f"*({t} *)({expr})"


def _eval(expr: str) -> gdb.Value:
    try:
        return gdb.parse_and_eval(expr)
    except gdb.error as first:
        alt = api._with_register_sigils(expr)
        if alt == expr:
            raise
        try:
            return gdb.parse_and_eval(alt)
        except gdb.error:
            raise first from None


def _short(v: gdb.Value, t) -> str:
    try:
        if t.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
            return "{…}"
        if t.code == gdb.TYPE_CODE_ARRAY:
            el = t.target().strip_typedefs()
            if el.sizeof == 1 and el.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR):
                raw = bytes(int(v[i]) & 0xFF for i in range(t.sizeof))
                s = raw.split(b"\0", 1)[0]
                txt = "".join(chr(b) if 32 <= b < 127 and b != 34 else f"\\x{b:02x}" for b in s[:80])
                return '"' + txt + '"' + ("…" if len(s) > 80 else "")
            return f"[{t.sizeof // max(1, el.sizeof)}]"
        if t.code == gdb.TYPE_CODE_PTR:
            n = int(v) & api.ptrmask()
            txt = api.hx(n)
            tgt = t.target().strip_typedefs()
            if n and tgt.sizeof == 1 and tgt.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR):
                try:
                    txt += f'  "{v.string(length=60, errors="replace")}"'
                except gdb.error:
                    pass
            else:
                sym = api.symbol(n) if n else None
                if sym:
                    txt += f" <{sym}>"
            return txt
        if t.code in (gdb.TYPE_CODE_INT, gdb.TYPE_CODE_CHAR, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_ENUM):
            n = int(v)
            if t.code == gdb.TYPE_CODE_ENUM:
                return v.format_string(styling=False)
            if t.code == gdb.TYPE_CODE_CHAR or (t.sizeof == 1):
                c = n & 0xFF
                return f"{n} {chr(c)!r}" if 32 <= c < 127 else str(n)
            return f"{n}" if -4096 < n < 4096 else f"{n} ({api.hx(n & ((1 << (8 * t.sizeof)) - 1))})"
        return v.format_string(styling=False, max_elements=8)[:120]
    except gdb.error as e:
        return f"<{str(e).splitlines()[0]}>"


KINDS = {gdb.TYPE_CODE_STRUCT: "struct", gdb.TYPE_CODE_UNION: "union", gdb.TYPE_CODE_ARRAY: "array",
         gdb.TYPE_CODE_PTR: "pointer"}


def _walk(v: gdb.Value, name: str, path: str, offset: int | None, expanded: set, limit: int, budget: list,
          force_open: bool = False) -> dict:
    budget[0] -= 1
    t = v.type.strip_typedefs()
    try:
        addr = api.hx(int(v.address)) if v.address is not None else None
    except gdb.error:
        addr = None
    node = {"name": name, "path": path, "type": str(v.type), "kind": KINDS.get(t.code, "scalar"), "size": t.sizeof,
            "offset": offset, "addr": addr, "value": _short(v, t)}
    open_ = force_open or path in expanded or path == ""
    children: list[dict] = []
    if t.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        node["expandable"] = True
        if open_:
            for f in t.fields():
                if budget[0] <= 0:
                    break
                if not hasattr(f, "bitpos"):  # static members
                    continue
                fname = f.name or "<anon>"
                try:
                    fv = v[f]
                except gdb.error:
                    continue
                child = _walk(fv, fname, f"{path}/{fname}" if path else fname, f.bitpos // 8, expanded, limit, budget)
                if f.bitsize:
                    child["bits"] = f"{f.bitpos % 8}+{f.bitsize}"
                children.append(child)
    elif t.code == gdb.TYPE_CODE_ARRAY:
        lo, hi = t.range()
        n = hi - lo + 1
        node["expandable"] = n > 0
        node["count"] = n
        el = t.target().strip_typedefs()
        if open_ and not (el.sizeof == 1 and path != "" and path not in expanded):
            for i in range(lo, min(hi + 1, lo + limit)):
                if budget[0] <= 0:
                    break
                children.append(_walk(v[i], f"[{i}]", f"{path}/{i}" if path else str(i), (i - lo) * el.sizeof, expanded, limit, budget))
            if n > limit:
                node["more"] = n - limit
    elif t.code == gdb.TYPE_CODE_PTR:
        tgt = t.target().strip_typedefs()
        n = int(v) & api.ptrmask()
        deref_ok = n >= 0x1000 and tgt.code not in (gdb.TYPE_CODE_VOID, gdb.TYPE_CODE_FUNC) and tgt.sizeof > 0
        node["expandable"] = bool(deref_ok)
        if deref_ok and open_:  # the top-level pointer opens its target by itself
            try:
                d = v.dereference()
                d.fetch_lazy()
                # Opening a pointer shows what it points to, fields included (one click, not two).
                children.append(_walk(d, f"*{name}", f"{path}/*" if path else "*", None, expanded, limit, budget, force_open=True))
            except gdb.error as e:
                node["value"] += f"  (can't read: {str(e).splitlines()[0]})"
    if children:
        node["children"] = children
    return node


@rpc("inspect.eval")
def inspect_eval(params: dict) -> dict:
    """{expr, as?: type ("struct node", "int[16]"), expanded?: [paths], limit?: array elements}
    → a value tree. Paths: "field", "field/3", "next/*" (a pointer's target)."""
    api.require_stopped()
    expr = str(params.get("expr") or "").strip()
    if not expr:
        raise BridgeError(GDB_ERROR, "enter an expression")
    full = _typed_expr(expr, params.get("as"))
    try:
        v = _eval(full)
        v.fetch_lazy()
    except gdb.error as e:
        msg = str(e).splitlines()[0]
        if "No symbol table" in msg or "No symbol" in msg:
            msg += " (no debug info: view memory as a type with `as`, e.g. int[16], or define your structs under Types)"
        raise BridgeError(GDB_ERROR, msg) from None
    limit = max(1, min(int(params.get("limit") or 64), 1024))
    budget = [2000]
    tree = _walk(v, expr, "", None, set(params.get("expanded") or []), limit, budget)
    return {"expr": full, "tree": tree, "truncated": budget[0] <= 0}
