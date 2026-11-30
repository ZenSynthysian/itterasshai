"""one_gadget constraint evaluation against fake registers and memory (no GDB: a subprocess with a
stub gdb module, so the stubs can't leak into other tests)."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PROGRAM = r'''
import sys, types, importlib.util
sys.path.insert(0, ROOT)
gdb = types.ModuleType("gdb"); sys.modules["gdb"] = gdb
api = types.ModuleType("itterasshai.bridge.api")
MEM = {0x7000: (0).to_bytes(8, "little") + (0x9000).to_bytes(8, "little"), 0x9000: b"sh\0\0\0\0\0\0"}
def read_mem(a, n):
    for base, data in MEM.items():
        if base <= a and a + n <= base + len(data):
            return data[a - base:a - base + n]
    raise Exception("unmapped")
class P: write = True
api.read_mem, api.ptrsize, api.ptrmask = read_mem, (lambda: 8), (lambda: (1 << 64) - 1)
api.page_of = lambda a: P() if 0x7000 <= a < 0x8000 else None
sys.modules["itterasshai.bridge.api"] = api
import itterasshai.bridge as br  # (before stubbing its registry)
for m in ("itterasshai.bridge.core_plugins.recon", "itterasshai.bridge.errors", "itterasshai.bridge.registry"):
    sys.modules[m] = types.ModuleType(m)
sys.modules["itterasshai.bridge.errors"].GDB_ERROR = 1
sys.modules["itterasshai.bridge.errors"].BridgeError = type("BridgeError", (Exception,), {})
sys.modules["itterasshai.bridge.registry"].rpc = lambda *a, **k: (lambda f: f)
br.api = api
import itterasshai.bridge.core_plugins as cp
cp.recon = sys.modules["itterasshai.bridge.core_plugins.recon"]
spec = importlib.util.spec_from_file_location("libcx", ROOT + "/itterasshai/bridge/core_plugins/libcx.py")
L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)
regs = {"rsp": 0x7000, "rax": 0, "rbx": 0x7000, "r12": 0x9000, "rbp": 0x7040, "r13": 0, "rdi": 0, "rcx": 0x1234}
for c, want in CASES:
    got = L.check_constraint(c, regs)
    print(("OK" if got == want else "BAD"), got, "|", c)
text = """0xd515f execve("/bin/sh", rbp-0x40, r13)
constraints:
  address rbp-0x40 is writable
  rdi == NULL || {"/bin/sh", rdi, NULL} is a valid argv
"""
g = L.parse_one_gadget(text)
print("OK" if g == [{"offset": 0xd515f, "call": 'execve("/bin/sh", rbp-0x40, r13)', "constraints": ["address rbp-0x40 is writable", 'rdi == NULL || {"/bin/sh", rdi, NULL} is a valid argv']}] else "BAD", "parse")
'''

CASES = [
    ("rsp & 0xf == 0x0", "ok"),
    ('rax == NULL || {"sh", rax, r12, NULL} is a valid argv', "ok"),
    ("rbx == NULL || (u16)[rbx] == 0x0", "ok"),
    ("address rbp-0x40 is writable", "ok"),
    ("rcx == NULL || {rcx, rax, r12, NULL} is a valid argv", "fail"),
    ("[r13] == NULL || r13 == NULL || r13 is a valid envp", "ok"),
    ("[rsp+0x40] == NULL || (s32)[[rsp+0x40]+0x4] <= 0x0", "unknown"),
    ("[rsp] == NULL || {[rsp], [rsp+0x8], ...} is a valid argv", "ok"),
    ("rsp & 0xf == 0x8", "fail"),
    ("something we can't parse", "unknown"),
]


def test_constraints_evaluate_like_one_gadget_means_them():
    code = f"ROOT = {ROOT!r}\nCASES = {CASES!r}\n" + PROGRAM
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "BAD" not in r.stdout and r.stdout.count("OK") == len(CASES) + 1, r.stdout
