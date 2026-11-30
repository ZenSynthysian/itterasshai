"""itterasshai doctor: is everything in place? Required things first, then optional extras,
each with how to fix it. Exit code 0 when everything required is there."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys

from . import paths

OK, BAD, OPT = "\033[32m✓\033[0m", "\033[31m✗\033[0m", "\033[33m○\033[0m"
if not sys.stdout.isatty():
    OK, BAD, OPT = "ok ", "XX ", "-- "

# Run inside GDB's Python: which of the bridge's modules does it have, with our fallback path?
_PROBE = r"""
import json, sys, importlib
out = {"python": sys.version.split()[0], "gdb": gdb.VERSION}
try:
    import pwndbg
    out["pwndbg"] = getattr(pwndbg, "__version__", "yes")
except Exception as e:
    out["pwndbg"] = None; out["pwndbg_error"] = str(e)
mods = {}
NAMES = ("websockets", "jedi", "pyflakes", "elftools", "pwnlib")
for name in NAMES:  # GDB's own Python first
    try:
        importlib.import_module(name); mods[name] = "own"
    except Exception:
        mods[name] = None
sys.path.extend(p for p in FALLBACK if p not in sys.path)  # then what the bridge adds at boot
for name in NAMES:
    if mods[name] is None:
        try:
            importlib.import_module(name); mods[name] = "fallback"
        except Exception:
            pass
out["modules"] = mods
import __main__
out["pwnio_own"] = hasattr(__main__, "Tube")  # the user's gdbinit sourced their own pwnio
print("ITT-DOCTOR " + json.dumps(out))
"""


def _gdb_probe(gdb: str) -> dict | None:
    fallback = paths.site_dirs()
    code = f"FALLBACK = {fallback!r}\n" + _PROBE
    try:
        r = subprocess.run([gdb, "-q", "-batch", "-ex", "python\n" + code + "\nend"], capture_output=True, text=True, timeout=90,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"error": str(e)}
    for line in (r.stdout + r.stderr).splitlines():
        if line.startswith("ITT-DOCTOR "):
            return json.loads(line[len("ITT-DOCTOR "):])
    return {"error": (r.stderr or r.stdout).strip()[-600:]}


def one_gadget() -> str | None:
    """On PATH, or in a gem bin folder (gem installs often aren't on PATH)."""
    import glob

    exe = shutil.which("one_gadget")
    if exe:
        return exe
    for pat in ("~/.local/share/gem/ruby/*/bin/one_gadget", "~/.gem/ruby/*/bin/one_gadget", "/usr/lib/ruby/gems/*/bin/one_gadget"):
        hits = sorted(glob.glob(os.path.expanduser(pat)))
        if hits:
            return hits[-1]
    return None


def _r2ghidra(r2: str) -> bool:
    try:
        out = subprocess.run([r2, "-q", "-c", "Lc", "--"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "r2ghidra" in out


def _paranoid() -> int | None:
    try:
        with open("/proc/sys/kernel/perf_event_paranoid") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def run(gdb_cmd: str = "pwndbg", port: int = 47330) -> int:
    bad = 0

    def line(mark, what, detail="", fix=""):
        nonlocal bad
        if mark == BAD:
            bad += 1
        print(f" {mark} {what}" + (f"  \033[2m{detail}\033[0m" if detail and sys.stdout.isatty() else f"  {detail}" if detail else ""))
        if fix and mark != OK:
            print(f"     → {fix}")

    print("Required")
    v = sys.version_info
    line(OK if v >= (3, 12) else BAD, f"Python {v.major}.{v.minor} (launcher)", "", "Python 3.12 or newer")
    gdb = shutil.which(gdb_cmd)
    line(OK if gdb else BAD, f"debugger command {gdb_cmd!r}", gdb or "not on PATH",
         "install pwndbg (https://pwndbg.re): Arch `pacman -S pwndbg`, others: its install.sh; or pass --gdb gdb if your gdbinit loads pwndbg")
    probe = _gdb_probe(gdb) if gdb else None
    if gdb:
        if not probe or "error" in probe:
            line(BAD, "GDB runs Python", (probe or {}).get("error", "")[:300], "GDB must be built with Python support")
        else:
            line(OK, f"GDB {probe['gdb']} with Python {probe['python']}")
            line(OK if probe["pwndbg"] else BAD, "pwndbg loads in GDB", str(probe.get("pwndbg") or probe.get("pwndbg_error", ""))[:200],
                 f"`{gdb_cmd}` must start GDB with pwndbg loaded")
            mods = probe["modules"]
            for name, why, fix in (("websockets", "bridge ↔ browser", "pip install websockets (into the Python GDB uses), or reinstall itterasshai so its own copy is used"),
                                   ("elftools", "symbols, relocations, checksec", "comes with pwndbg; pip install pyelftools")):
                where = mods.get(name)
                line(OK if where else BAD, f"{name} in GDB's Python ({why})", "via itterasshai's packages" if where == "fallback" else "", fix)
            bundled = os.path.join(paths.ROOT, "itterasshai", "pwnio.py")
            own = probe.get("pwnio_own")
            line(OK if own or os.path.isfile(bundled) else BAD, "pwnio (program I/O, exploit script)",
                 "your own copy, loaded by your gdbinit" if own else "bundled copy", "reinstall itterasshai: itterasshai/pwnio.py is missing")
    ui = paths.ui_dist()
    line(OK if ui else BAD, "UI built", ui or "ui/dist is missing", "make ui   (needs Node.js and pnpm)")

    print("\nOptional")
    if probe and "modules" in probe:
        for name, why in (("jedi", "completion, signatures and hover in the exploit editor"), ("pyflakes", "error underlines in the exploit editor")):
            where = probe["modules"].get(name)
            line(OK if where else OPT, f"{name} ({why})", "via itterasshai's packages" if where == "fallback" else "", f"pip install {name}")
        where = probe["modules"].get("pwnlib")
        line(OK if where else OPT, "pwntools in GDB's Python (%n payloads in Format string; p64/flat from pwntools)", "",
             "pacman -S python-pwntools, or pip install pwntools (for the Python GDB uses)")
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    line(OK if cc else OPT, "C compiler (your own structs under Inspect → Types)", cc or "", "install gcc")
    line(OK if shutil.which("ROPgadget") else OPT, "ROPgadget (Gadgets window)", "", "pacman -S ropgadget, or pip install ropgadget")
    og = one_gadget()
    line(OK if og else OPT, "one_gadget (one_gadget tab: gadgets checked live)", og or "", "gem install one_gadget")
    r2 = shutil.which("r2") or shutil.which("radare2")
    if r2:
        ghidra = _r2ghidra(r2)
        line(OK if ghidra else OPT, "radare2 + r2ghidra (Decompiler window)", r2 if ghidra else "r2ghidra missing: r2's simpler pseudo-code is used",
             "r2pm -U && r2pm -ci r2ghidra")
    else:
        line(OPT, "radare2 + r2ghidra (Decompiler window)", "", "pacman -S radare2, then r2pm -ci r2ghidra")
    line(OK if shutil.which("seccomp-tools") else OPT, "seccomp-tools (BPF listing in the Seccomp window; the table works without it)", "",
         "gem install seccomp-tools")
    rr = shutil.which("rr")
    par = _paranoid()
    if rr:
        line(OK if par is not None and par <= 1 else OPT, "rr (reverse execution through libc)", f"perf_event_paranoid = {par}",
             "sudo sysctl kernel.perf_event_paranoid=1   (rr needs ≤ 1)")
    else:
        line(OPT, "rr (reverse execution through libc)", "", "install rr; without it, reverse uses GDB's record (not through libc)")
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            free = True
        except OSError:
            free = False
    line(OK if free else OPT, f"port {port} free", "" if free else "in use (another session?)",
         "a second session uses a random port: it works, but saved theme/layout belong to the fixed port's origin")

    print()
    print("All required pieces are in place." if not bad else f"{bad} required item{'s' if bad > 1 else ''} missing (see → above).")
    return 0 if not bad else 1
