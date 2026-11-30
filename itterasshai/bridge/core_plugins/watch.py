"""Watch expressions: the UI sends its list on every stop and gets each one evaluated.

Expressions are GDB's (`$rax`, `*(long*)($rbp-8)`, `counter`, `buf`), and bare register names
work like everywhere else in Itterasshai (`rsp+8`).
"""

from __future__ import annotations

import gdb

from itterasshai.bridge import api
from itterasshai.bridge.registry import rpc

_INT_CODES = {gdb.TYPE_CODE_INT, gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ENUM, gdb.TYPE_CODE_BOOL, gdb.TYPE_CODE_CHAR}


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


def evaluate(expr: str) -> dict:
    try:
        v = _eval(expr)
        t = v.type.strip_typedefs()
        out = {"expr": expr, "type": str(v.type), "error": None}
        if t.code in _INT_CODES:
            n = int(v) & api.ptrmask() if t.code == gdb.TYPE_CODE_PTR or t.sizeof >= api.ptrsize() else int(v)
            out["value"] = api.hx(n & api.ptrmask()) if n >= 0 or t.code == gdb.TYPE_CODE_PTR else str(n)
            out["dec"] = str(int(v))
            if t.sizeof >= api.ptrsize() and n >= 0x1000:
                out["chain"] = api.chain_text(n)
                out["kind"] = api.kind_of_page(api.page_of(n))
        else:
            out["value"] = v.format_string(styling=False, max_elements=24, repeat_threshold=8)[:300]
        return out
    except Exception as e:  # noqa: BLE001 - one bad expression must not break the others
        return {"expr": expr, "error": str(e).split("\n")[0][:200], "value": None}


@rpc("watch.eval")
def watch_eval(params: dict) -> dict:
    exprs = [str(e) for e in params.get("exprs", [])][:64]
    if api.inferior_state() != "stopped":
        return {"results": [{"expr": e, "error": "the program is not stopped", "value": None} for e in exprs]}
    return {"results": [evaluate(e) for e in exprs]}
