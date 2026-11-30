"""Reading/writing memory and registers, and resolving expressions to addresses."""

import base64

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import rpc

MAX_READ = 64 * 1024


@rpc("addr.resolve")
def addr_resolve(params: dict) -> dict:
    """'rsp+0x40', 'main', '$rip', '0x401000' → {addr, sym, kind, perm, objfile, offset}."""
    try:
        addr = api.resolve(str(params["expr"]))
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, str(e)) from None
    return api.describe_addr(addr)


@rpc("mem.read")
def mem_read(params: dict) -> dict:
    addr = api.resolve(str(params["addr"]))
    size = max(1, min(int(params.get("size", 256)), MAX_READ))
    try:
        data = api.read_mem(addr, size)
    except gdb.MemoryError as e:
        raise BridgeError(GDB_ERROR, f"cannot read {size} bytes at {hex(addr)}: {e}") from None
    return {"addr": api.hx(addr), "b64": base64.b64encode(data).decode(), **{"region": api.describe_addr(addr)}}


@rpc("mem.write")
def mem_write(params: dict) -> dict:
    addr = api.resolve(str(params["addr"]))
    data = base64.b64decode(params["b64"]) if "b64" in params else bytes.fromhex(params["hex"])
    try:
        api.write_mem(addr, data)
    except gdb.MemoryError as e:
        raise BridgeError(GDB_ERROR, f"cannot write at {hex(addr)}: {e}") from None
    events.refresh_all("edit")
    return {"addr": api.hx(addr), "written": len(data)}


@rpc("reg.write")
def reg_write(params: dict) -> dict:
    name = str(params["name"]).lstrip("$")
    if not name.isidentifier():
        raise BridgeError(GDB_ERROR, f"bad register name {name!r}")
    api.require_stopped()
    gdb.execute(f"set ${name} = {params['value']}", to_string=True)
    events.refresh_all("edit")
    return {"name": name, "value": api.hx(int(gdb.parse_and_eval(f"${name}")) & api.ptrmask())}
