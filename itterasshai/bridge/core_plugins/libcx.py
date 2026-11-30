"""one_gadget, checked live; and which libc it is, from leaked addresses.

one_gadget lists the "execve('/bin/sh')" spots in a libc with the conditions each needs
(`rsp & 0xf == 0`, `[rsp+0x70] == NULL`, `rbx == NULL || (u16)[rbx] == 0`, …). Here every
condition is evaluated against the registers and memory *at this stop*, so at the moment you'd
jump (the ret of your overflow, the call through a hook) you see which ones work right now.

Libc identification: give leaked addresses of a few symbols; local libcs (loaded, bundled with the
challenge, or in a libc folder you name) are matched offline: the base must come out page-aligned
and the same for every symbol. libc.rip is asked only on request (it gets the low 12 bits of each
address, which is all it uses).
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import urllib.request

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.core_plugins import recon
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

_OG: dict = {}  # (path, mtime, level) -> gadgets


def one_gadget_bin() -> str | None:
    exe = shutil.which("one_gadget")
    if exe:
        return exe
    for pat in ("~/.local/share/gem/ruby/*/bin/one_gadget", "~/.gem/ruby/*/bin/one_gadget", "/usr/lib/ruby/gems/*/bin/one_gadget"):
        hits = sorted(glob.glob(os.path.expanduser(pat)))
        if hits:
            return hits[-1]
    return None


def parse_one_gadget(text: str) -> list[dict]:
    out, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^(0x[0-9a-f]+)\s+(.*)$", line)
        if m:
            cur = {"offset": int(m.group(1), 16), "call": m.group(2).strip(), "constraints": []}
            out.append(cur)
        elif cur is not None and line.startswith("  ") and line.strip() and not line.strip().startswith("constraints"):
            cur["constraints"].append(line.strip())
    return out


def gadgets_for(path: str, level: int = 0) -> list[dict]:
    exe = one_gadget_bin()
    if exe is None:
        raise BridgeError(GDB_ERROR, "one_gadget isn't installed (gem install one_gadget)")
    key = (path, os.path.getmtime(path), level)
    if key not in _OG:
        r = subprocess.run([exe, "--level", str(level), path], capture_output=True, text=True, timeout=120)
        _OG[key] = parse_one_gadget(r.stdout)
    return _OG[key]


# ---------------------------------------------------------------- constraint evaluation

class _Unknown(Exception):
    pass


_TOK = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_][A-Za-z0-9_]*|\(\s*[us](?:8|16|32|64)\s*\)|==|!=|<=|>=|\|\||&&|[\[\]+\-*&<>(){},])")
_REGS = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
         "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "rip", "eip"}


class _Eval:
    def __init__(self, text: str, regs: dict[str, int]):
        self.toks = [t.strip() for t in _TOK.findall(text)]
        if "".join(self.toks).replace(" ", "") != re.sub(r"\s+", "", text):
            raise _Unknown(text)
        self.i, self.regs = 0, regs

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self, want=None):
        t = self.peek()
        if want is not None and t != want:
            raise _Unknown(f"expected {want}")
        self.i += 1
        return t

    def value(self) -> int:  # sum := term (+|- term)*
        v = self.term()
        while self.peek() in ("+", "-"):
            op = self.take()
            w = self.term()
            v = v + w if op == "+" else v - w
        return v

    def term(self) -> int:
        v = self.factor()
        while self.peek() == "*":
            self.take()
            v *= self.factor()
        return v

    def factor(self) -> int:
        t = self.peek()
        if t is None:
            raise _Unknown("end")
        if t.startswith("(") and t != "(":  # a cast: (u16)[x]
            m = re.match(r"\(\s*([us])(\d+)\s*\)", t)
            self.take()
            signed, bits = m.group(1) == "s", int(m.group(2))
            if self.peek() != "[":
                raw = self.factor() & ((1 << bits) - 1)
            else:
                raw = self.mem(bits // 8)
            if signed and raw >> (bits - 1):
                raw -= 1 << bits
            return raw
        if t == "[":
            return self.mem(api.ptrsize())
        if t == "(":
            self.take()
            v = self.value()
            self.take(")")
            return v
        if t == "-":
            self.take()
            return -self.factor()
        self.take()
        if t == "NULL":
            return 0
        if t in self.regs:
            return self.regs[t]
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", t):
            return int(t, 0)
        raise _Unknown(t)

    def mem(self, size: int) -> int:
        self.take("[")
        a = self.value()
        self.take("]")
        try:
            return int.from_bytes(api.read_mem(a & api.ptrmask(), size), "little")
        except Exception:  # noqa: BLE001
            raise _Unknown(f"unreadable {a:#x}") from None

    def bitand(self) -> int:  # one_gadget writes `rsp & 0xf == 0x0` meaning (rsp & 0xf) == 0
        v = self.value()
        while self.peek() == "&":
            self.take()
            v &= self.value()
        return v


def _readable(a: int) -> bool:
    try:
        api.read_mem(a & api.ptrmask(), 1)
        return True
    except Exception:  # noqa: BLE001
        return False


def _writable(a: int) -> bool:
    p = api.page_of(a & api.ptrmask())
    return bool(p is not None and p.write)


def _list_ok(items: list[str], regs: dict, kind: str) -> bool:
    """`{"sh", rax, r12, NULL} is a valid argv`: entries until the first NULL must be pointers to
    readable memory (a string). `...` continues reading from the last address's array."""
    w = api.ptrsize()
    for k, it in enumerate(items):
        it = it.strip()
        if it == "...":
            # {[rsp+0x70], [rsp+0x78], ...}: keep reading qwords after the last one, up to 16.
            m = re.match(r"\[(.*)\]$", items[k - 1].strip())
            if not m:
                return True
            base = _Eval(m.group(1), regs).value() + w
            for j in range(16):
                try:
                    v = int.from_bytes(api.read_mem(base + j * w, w), "little")
                except Exception:  # noqa: BLE001
                    return False
                if v == 0:
                    return True
                if not _readable(v):
                    return False
            return False
        if it.startswith('"'):
            continue
        v = _Eval(it, regs).value() if it != "NULL" else 0
        if v == 0:
            return True
        if not _readable(v):
            return False
    return True


def check_term(term: str, regs: dict) -> bool:
    t = term.strip()
    m = re.fullmatch(r"\{(.*)\} is a valid (argv|envp)", t)
    if m:
        return _list_ok(m.group(1).split(","), regs, m.group(2))
    m = re.fullmatch(r"(.+?) is a valid (argv|envp)", t)
    if m:  # r13 is a valid envp: a NULL-terminated array of readable pointers
        a = _Eval(m.group(1), regs).value()
        w = api.ptrsize()
        for j in range(64):
            try:
                v = int.from_bytes(api.read_mem(a + j * w, w), "little")
            except Exception:  # noqa: BLE001
                return False
            if v == 0:
                return True
            if not _readable(v):
                return False
        return False
    m = re.fullmatch(r"(?:address )?(.+?) is writable", t) or re.fullmatch(r"writable: (.+)", t)
    if m:
        return _writable(_Eval(m.group(1), regs).value())
    m = re.fullmatch(r"(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)", t)
    if m:
        lhs, op, rhs = m.groups()
        a = _Eval(lhs, regs)
        x = a.bitand()
        if a.peek() is not None:
            raise _Unknown(t)
        y = _Eval(rhs, regs).value()
        sx = x if x < 1 << 63 else x - (1 << 64)
        sy = y if y < 1 << 63 else y - (1 << 64)
        return {"==": x == y, "!=": x != y, "<=": sx <= sy, ">=": sx >= sy, "<": sx < sy, ">": sx > sy}[op]
    raise _Unknown(t)


def check_constraint(text: str, regs: dict) -> str:
    """'ok' | 'fail' | 'unknown' for one constraint line (|| and && between terms)."""
    unknown = False
    for alt in text.split("||"):
        try:
            if all(check_term(t, regs) for t in alt.split("&&")):
                return "ok"
        except _Unknown:
            unknown = True
        except Exception:  # noqa: BLE001
            unknown = True
    return "unknown" if unknown else "fail"


def _regs() -> dict[str, int]:
    out = {}
    for name, v in api.regs():
        if v is not None:
            out[name] = v
    return out


@rpc("onegadget.list")
def onegadget_list(params: dict) -> dict:
    """{path?, level?} → gadgets of the loaded (or given) libc, each constraint checked now."""
    path, base = recon.loaded_libc()
    use = params.get("path") or path
    if not use:
        bundled = recon._bundled_libcs()
        use = bundled[0] if bundled else None
    if not use:
        raise BridgeError(GDB_ERROR, "no libc: start the program (or put the challenge's libc.so.6 next to it)")
    same = path is not None and os.path.realpath(use) == os.path.realpath(path)
    gadgets = gadgets_for(use, int(params.get("level") or 0))
    live = same and api.inferior_state() == "stopped"
    regs = _regs() if live else {}
    rows = []
    for g in gadgets:
        checks = [{"text": c, "state": check_constraint(c, regs) if live else "unknown"} for c in g["constraints"]]
        states = {c["state"] for c in checks}
        verdict = "fail" if "fail" in states else "unknown" if "unknown" in states else "ok"
        rows.append({"offset": api.hx(g["offset"]), "addr": api.hx(base + g["offset"]) if same and base else None,
                     "call": g["call"], "checks": checks, "verdict": verdict if live else "unknown"})
    order = {"ok": 0, "unknown": 1, "fail": 2}
    rows.sort(key=lambda r: order[r["verdict"]])
    return {"path": use, "base": api.hx(base) if same and base else None, "live": live, "gadgets": rows,
            "pc": api.hx(api.pc()) if live else None, "tool": one_gadget_bin()}


# ---------------------------------------------------------------- which libc is it?

def _candidates(extra_dir: str | None) -> list[str]:
    out = []
    path, _ = recon.loaded_libc()
    if path:
        out.append(path)
    out += recon._bundled_libcs()
    dirs = [d for d in (extra_dir, os.environ.get("ITTERASSHAI_LIBC_DIR"), os.path.expanduser("~/libc-database/db"),
                        os.path.expanduser("~/libc-database/libs")) if d]
    for d in dirs:
        for pat in ("*.so", "libc*.so*", "*/libc.so.6", "*/libc-*.so"):
            out += glob.glob(os.path.join(os.path.expanduser(d), pat))
    seen, uniq = set(), []
    for p in out:
        rp = os.path.realpath(p)
        if rp not in seen and os.path.isfile(rp):
            seen.add(rp)
            uniq.append(p)
    return uniq[:400]


def _version(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            blob = f.read()
        m = re.search(rb"GNU C Library \(([^)]*)\) [a-z ]*release version ([\d.]+)", blob)
        return f"{m.group(2).decode()} ({m.group(1).decode()})" if m else None
    except OSError:
        return None


@rpc("libc.identify", main_thread=False)
def libc_identify(params: dict) -> dict:
    """{leaks: {symbol: address}, dir?: extra folder of libcs} → local libcs where every leak gives
    the same page-aligned base."""
    leaks = {str(k): int(str(v), 0) for k, v in (params.get("leaks") or {}).items() if str(v).strip()}
    if not leaks:
        raise BridgeError(GDB_ERROR, "enter at least one symbol and its leaked address")
    hits, checked = [], 0
    for p in _candidates(params.get("dir")):
        try:
            syms = recon.libc_symbols(p)
        except Exception:  # noqa: BLE001
            continue
        checked += 1
        if not all(n in syms for n in leaks):
            continue
        bases = {leaks[n] - syms[n] for n in leaks}
        if len(bases) == 1:
            b = bases.pop()
            if b & 0xFFF == 0 and b > 0:
                hits.append({"path": p, "base": api.hx(b), "version": _version(p),
                             "useful": {n: api.hx(b + syms[n]) for n in ("system", "/bin/sh", "execve", "__libc_start_main") if n in syms}})
    return {"matches": hits, "checked": checked}


@rpc("libc.rip", main_thread=False)
def libc_rip(params: dict) -> dict:
    """{leaks: {symbol: address}} → libc.rip's matches. Online: sends only the low 12 bits."""
    leaks = {str(k): int(str(v), 0) & 0xFFF for k, v in (params.get("leaks") or {}).items() if str(v).strip()}
    if not leaks:
        raise BridgeError(GDB_ERROR, "enter at least one symbol and its leaked address")
    body = json.dumps({"symbols": {k: hex(v) for k, v in leaks.items()}}).encode()
    req = urllib.request.Request("https://libc.rip/api/find", data=body, headers={"Content-Type": "application/json", "User-Agent": "itterasshai"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode())
    except Exception as e:  # noqa: BLE001
        raise BridgeError(GDB_ERROR, f"libc.rip: {e}") from None
    out = []
    for m in data[:20]:
        out.append({"id": m.get("id"), "buildid": m.get("buildid"), "download": m.get("download_url"),
                    "symbols": {k: m.get("symbols", {}).get(k) for k in ("system", "str_bin_sh", "__libc_start_main", "puts") if m.get("symbols", {}).get(k)}})
    return {"matches": out}


_ = gdb  # (gdb is imported for the registry's main-thread RPCs)
