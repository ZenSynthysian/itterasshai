"""Reverse execution: GDB's `record full` on/off and its state (pushed on every stop).

Note: GDB's recorder can't follow instructions it doesn't model (AVX2/BMI2 in glibc builds for
x86-64-v3, e.g. CachyOS). The UI pauses the recording around library calls; see lib/actions.ts.
"""

import re

import gdb

from itterasshai.bridge import api, events
from itterasshai.bridge.errors import GDB_ERROR, BridgeError
from itterasshai.bridge.registry import StopContext, on_stop, rpc


def status() -> dict:
    try:
        text = gdb.execute("info record", to_string=True)
    except gdb.error:
        text = ""
    if "No recording is currently active" in text or not text.strip():
        return {"active": False, "replaying": False, "insns": None, "method": None}
    m = re.search(r"Log contains (\d+) instructions", text)
    method = "full" if "record-full" in text else "btrace" if "btrace" in text else "other"
    return {"active": True, "replaying": "Replay mode" in text, "insns": int(m.group(1)) if m else None, "method": method}


@on_stop("record", order=5, budget_ms=10)
def record_slice(ctx: StopContext) -> dict:
    return status()


@rpc("record.status")
def record_status(params: dict) -> dict:
    return status()


@rpc("record.set")
def record_set(params: dict) -> dict:
    api.require_stopped()
    on = bool(params.get("on", True))
    cur = status()
    try:
        if on and not cur["active"]:
            gdb.execute("record full", to_string=True)
        elif not on and cur["active"]:
            gdb.execute("record stop", to_string=True)
    except gdb.error as e:
        raise BridgeError(GDB_ERROR, str(e)) from None
    st = status()
    events.broadcast("record.state", st)
    return st
