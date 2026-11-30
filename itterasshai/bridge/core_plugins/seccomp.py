"""Seccomp viewer: the filter the program installs, caught in this process, as a table.

Silent breakpoints (never stopping the program) on libc's prctl() and syscall() catch
prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) and syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
flags, &prog) (libseccomp's seccomp_load goes through one of them) and copy the BPF program.
A small classic-BPF interpreter then runs it for every syscall number: ALLOW / KILL / ERRNO(n) /
TRAP / …, "depends on arguments" when the verdict changes with the arguments, and the classic
bypasses (x32 syscall numbers, 32-bit syscalls) when the filter doesn't close them.
seccomp-tools' disassembly is shown too when it's installed.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

STATE: dict = {"pid": None, "bps": [], "filters": []}

ARCH_X86_64, ARCH_I386 = 0xC000003E, 0x40000003
X32_BIT = 0x40000000
ACTIONS = {0x80000000: "KILL_PROCESS", 0x00000000: "KILL_THREAD", 0x00030000: "TRAP", 0x00050000: "ERRNO",
           0x7FC00000: "USER_NOTIF", 0x7FF00000: "TRACE", 0x7FFC0000: "LOG", 0x7FFF0000: "ALLOW"}
WATCH = ["read", "write", "open", "openat", "openat2", "close", "sendfile", "readv", "writev", "pread64", "preadv", "preadv2",
         "mmap", "mprotect", "execve", "execveat", "fork", "vfork", "clone", "ptrace", "socket", "connect", "getdents64",
         "name_to_handle_at", "open_by_handle_at", "io_uring_setup", "exit", "exit_group"]


# ---------------------------------------------------------------- syscall names

_NAMES: dict = {}


def syscall_names(arch: str = "amd64") -> dict[int, str]:
    if arch in _NAMES:
        return _NAMES[arch]
    names: dict[int, str] = {}
    try:
        import importlib

        mod = importlib.import_module(f"pwnlib.constants.linux.{arch}")
        for k in dir(mod):
            if k.startswith("SYS_"):
                v = int(getattr(mod, k))
                if 0 <= v < 1024:
                    names.setdefault(v, k[4:])
    except Exception:  # noqa: BLE001
        names = {0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect", 40: "sendfile", 56: "clone",
                 57: "fork", 58: "vfork", 59: "execve", 60: "exit", 101: "ptrace", 231: "exit_group", 257: "openat",
                 322: "execveat", 437: "openat2"}
    _NAMES[arch] = names
    return names


# ---------------------------------------------------------------- classic BPF


def run_bpf(prog: bytes, nr: int, arch: int = ARCH_X86_64, args: tuple = (0,) * 6, ip: int = 0) -> int:
    data = struct.pack("<IIQ6Q", nr & 0xFFFFFFFF, arch, ip, *[a & 0xFFFFFFFFFFFFFFFF for a in args])
    ins = [struct.unpack_from("<HBBI", prog, i) for i in range(0, len(prog) - len(prog) % 8, 8)]
    A = X = 0
    M = [0] * 16
    pc = 0
    for _ in range(4096):
        if pc >= len(ins):
            return 0  # fell off: KILL
        code, jt, jf, k = ins[pc]
        cls = code & 0x07
        pc += 1
        if cls == 0x00:  # LD
            mode = code & 0xE0
            if mode == 0x20:
                A = struct.unpack_from("<I", data, k)[0] if k + 4 <= len(data) else 0
            elif mode == 0x00:
                A = k
            elif mode == 0x60:
                A = M[k & 15]
            elif mode == 0x80:
                A = len(data)
        elif cls == 0x01:  # LDX
            mode = code & 0xE0
            X = k if mode == 0x00 else M[k & 15] if mode == 0x60 else len(data) if mode == 0x80 else X
        elif cls == 0x02:
            M[k & 15] = A
        elif cls == 0x03:
            M[k & 15] = X
        elif cls == 0x04:  # ALU
            op, src = code & 0xF0, (X if code & 0x08 else k)
            A = {0x00: A + src, 0x10: A - src, 0x20: A * src, 0x30: A // src if src else 0, 0x40: A | src, 0x50: A & src,
                 0x60: A << (src & 31), 0x70: A >> (src & 31), 0x80: -A, 0x90: A % src if src else 0, 0xA0: A ^ src}.get(op, A)
            A &= 0xFFFFFFFF
        elif cls == 0x05:  # JMP
            op, src = code & 0xF0, (X if code & 0x08 else k)
            if op == 0x00:
                pc += k
            else:
                cond = {0x10: A == src, 0x20: A > src, 0x30: A >= src, 0x40: bool(A & src)}.get(op, False)
                pc += jt if cond else jf
        elif cls == 0x06:  # RET
            return A if code & 0x10 else k
        elif cls == 0x07:  # MISC
            if code & 0xF8 == 0x00:
                X = A
            else:
                A = X
    return 0


def verdict(ret: int) -> str:
    act = ret & 0xFFFF0000
    name = ACTIONS.get(act, f"0x{act:08x}")
    if name == "ERRNO":
        return f"ERRNO({ret & 0xFFFF})"
    if name in ("TRACE", "TRAP"):
        return f"{name}({ret & 0xFFFF})" if ret & 0xFFFF else name
    return name


_VARIANTS = [(0,) * 6, (0xFFFFFFFFFFFFFFFF,) * 6, (1, 2, 4, 1, 2, 4), (7, 7, 7, 7, 7, 7), (0x10, 0x20, 0x40, 0x80, 0x100, 0x200)]


def analyze(prog: bytes) -> dict:
    names = syscall_names("amd64")
    table = []
    for nr in sorted(set(range(0, 470)) | set(names)):
        vs = [verdict(run_bpf(prog, nr, ARCH_X86_64, a)) for a in _VARIANTS]
        table.append({"nr": nr, "name": names.get(nr, f"sys_{nr}"), "verdict": vs[0], "depends": len(set(vs)) > 1,
                      "variants": sorted(set(vs)) if len(set(vs)) > 1 else None})
    by = {r["name"]: r for r in table}
    hints = []
    killed = lambda n: n in by and by[n]["verdict"] != "ALLOW" and not by[n]["depends"]  # noqa: E731
    allowed = lambda n: n in by and by[n]["verdict"] == "ALLOW"  # noqa: E731
    if killed("execve") and killed("execveat"):
        orw = [n for n in ("open", "openat", "openat2") if allowed(n)]
        rd = [n for n in ("read", "pread64", "readv", "preadv", "preadv2", "sendfile", "mmap") if allowed(n)]
        wr = [n for n in ("write", "writev", "sendfile") if allowed(n)]
        if orw and rd and wr:
            hints.append(f"no execve: read the flag instead (ORW): {orw[0]} + {rd[0]} + {wr[0]}")
        elif orw and rd:
            hints.append(f"no execve and no plain write: {orw[0]} + {rd[0]}, then leak it another way (side channel?)")
    if allowed("execve") or allowed("execveat"):
        hints.append("execve is allowed: a shell works")
    # x32: the same numbers with bit 30 set, if the filter doesn't reject nr >= 0x40000000
    if by.get("execve", {}).get("verdict") != "ALLOW":
        x = verdict(run_bpf(prog, 59 | X32_BIT, ARCH_X86_64))
        if x == "ALLOW":
            hints.append("x32 ABI bypass: syscall number 0x40000000|59 (execve) is allowed: the filter doesn't check nr < 0x40000000 "
                         "(works only if the kernel has x32 enabled: CONFIG_X86_X32_ABI)")
    i386 = verdict(run_bpf(prog, 11, ARCH_I386))  # execve on i386 is 11
    if i386 == "ALLOW" and by.get("execve", {}).get("verdict") != "ALLOW":
        hints.append("32-bit bypass: the filter doesn't check the architecture: int 0x80 execve (nr 11) is allowed")
    default = max({r["verdict"] for r in table}, key=lambda v: sum(1 for r in table if r["verdict"] == v))
    return {"table": table, "default": default, "hints": hints,
            "watch": [by[n] for n in WATCH if n in by],
            "exceptions": [r for r in table if r["verdict"] != default or r["depends"]]}


_DIS: dict = {}


def disasm(prog: bytes) -> str | None:
    if prog in _DIS:
        return _DIS[prog]
    _DIS[prog] = out = _disasm(prog)
    return out


def _disasm(prog: bytes) -> str | None:
    exe = shutil.which("seccomp-tools")
    if not exe:
        return None
    with tempfile.NamedTemporaryFile(suffix=".bpf", delete=False) as f:
        f.write(prog)
        path = f.name
    try:
        r = subprocess.run([exe, "disasm", path], capture_output=True, text=True, timeout=20)
        return r.stdout or r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"(seccomp-tools failed: {e})"
    finally:
        os.unlink(path)


# ---------------------------------------------------------------- catching the filter


def _mem(a: int, n: int) -> bytes:
    return bytes(gdb.selected_inferior().read_memory(a, n))


def _reg(r: str) -> int:
    return int(gdb.parse_and_eval("$" + r)) & 0xFFFFFFFFFFFFFFFF


class _CatchBp(gdb.Breakpoint):
    def __init__(self, spec: str, kind: str):
        super().__init__(spec, internal=True)
        self.silent = True
        self.kind = kind

    def stop(self) -> bool:  # noqa: D102
        try:
            prog_ptr = None
            if self.kind == "prctl" and _reg("rdi") == 22 and _reg("rsi") == 2:  # PR_SET_SECCOMP, MODE_FILTER
                prog_ptr = _reg("rdx")
            elif self.kind == "syscall" and _reg("rdi") == 317 and _reg("rsi") == 1:  # SYS_seccomp, SET_MODE_FILTER
                prog_ptr = _reg("rcx")
            if prog_ptr:
                pid = gdb.selected_inferior().pid
                if pid != STATE["pid"]:
                    STATE.update(pid=pid, filters=[])
                n = struct.unpack("<H", _mem(prog_ptr, 2))[0]
                fp = struct.unpack("<Q", _mem(prog_ptr + 8, 8))[0]
                prog = _mem(fp, n * 8)
                ret = struct.unpack("<Q", _mem(_reg("rsp"), 8))[0]
                f = {"index": len(STATE["filters"]), "via": self.kind, "insns": n, "bpf": prog.hex(),
                     "caller": api.hx(ret), "caller_sym": None}
                STATE["filters"].append(f)
                events.broadcast("seccomp.filter", {"index": f["index"], "insns": n, "via": self.kind})
        except Exception as e:  # noqa: BLE001
            gdb.write(f"[seccomp] {e}\n")
        return False


def arm() -> None:
    """Once per GDB session: pending breakpoints by name resolve in every run (and after an exec),
    so even a filter installed before the first stop is caught."""
    if STATE["bps"]:
        return
    old = gdb.parameter("breakpoint pending")
    gdb.execute("set breakpoint pending on", to_string=True)
    try:
        for name in ("prctl", "syscall"):
            try:
                STATE["bps"].append(_CatchBp(name, name))
            except gdb.error:
                pass
    finally:
        gdb.execute(f"set breakpoint pending {'auto' if old is None else 'on' if old else 'off'}", to_string=True)


def _arm_soon() -> None:
    try:
        arm()
    except Exception as e:  # noqa: BLE001
        gdb.write(f"[seccomp] couldn't arm: {e}\n")


gdb.post_event(_arm_soon)


def _proc_status(pid: int | None) -> dict:
    out = {"mode": None, "filters": None, "no_new_privs": None}
    if not pid:
        return out
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                v = v.strip()
                if k == "Seccomp":
                    out["mode"] = {"0": "off", "1": "strict", "2": "filter"}.get(v, v)
                elif k == "Seccomp_filters":
                    out["filters"] = int(v)
                elif k == "NoNewPrivs":
                    out["no_new_privs"] = v == "1"
    except OSError:
        pass
    return out


@rpc("seccomp.status")
def seccomp_status(params: dict) -> dict:
    """The process's seccomp state and the filters caught while it ran, analysed."""
    pid = api.pid()
    caught = []
    for f in (STATE["filters"] if STATE["pid"] == pid else []):
        prog = bytes.fromhex(f["bpf"])
        caught.append({**f, "caller_sym": api.symbol(int(f["caller"], 16)) if api.inferior_state() == "stopped" else None,
                       **analyze(prog), "disasm": disasm(prog) if params.get("disasm", True) else None})
    return {"pid": pid, "proc": _proc_status(pid), "caught": caught, "armed": bool(STATE["bps"]),
            "tool": shutil.which("seccomp-tools")}


@rpc("seccomp.analyze", main_thread=False)
def seccomp_analyze(params: dict) -> dict:
    """{bpf: hex}: analyse any filter (e.g. dumped elsewhere)."""
    try:
        prog = bytes.fromhex(str(params["bpf"]).replace(" ", ""))
    except ValueError:
        raise BridgeError(GDB_ERROR, "bpf must be hex bytes") from None
    return {**analyze(prog), "disasm": disasm(prog)}
