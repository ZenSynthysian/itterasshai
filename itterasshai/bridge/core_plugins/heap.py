"""Heap: bins on every stop *while a Heap window is open* (lazy), chunk pages on demand."""

from itterasshai.bridge import api
from itterasshai.bridge.registry import StopContext, on_stop, rpc

FIRST_PAGE = 300


@on_stop("heap", order=90, budget_ms=150, lazy=True)
def heap_slice(ctx: StopContext) -> dict:
    bins = api.heap_bins()
    if bins.get("state") != "ok":
        return bins
    walk = api.heap_chunks(0, FIRST_PAGE, bins)
    prev = {c["addr"]: c["status"] for c in (ctx.prev or {}).get("chunks", [])}
    for c in walk["chunks"]:
        c["changed"] = bool(prev) and prev.get(c["addr"]) != c["status"]
    return {**bins, **walk}


@rpc("heap.chunks")
def heap_chunks_rpc(params: dict) -> dict:
    return api.heap_chunks(int(params.get("offset", 0)), max(1, min(int(params.get("limit", 400)), 5000)))


# ---------------------------------------------------------------- heap map (+ problems, history)

from collections import deque  # noqa: E402

HISTORY: deque = deque(maxlen=80)  # [{stop_id, events}] for the current process
_HIST_PID = {"pid": None}


def _q(addr: int) -> int | None:
    try:
        return int.from_bytes(api.read_mem(addr, api.ptrsize()), "little")
    except Exception:  # noqa: BLE001
        return None


def _in_heap(v: int, lo: int, hi: int) -> bool:
    return lo <= v < hi


def safe_linking() -> bool:
    """Does this glibc mangle tcache/fastbin next pointers (2.32+)? pwndbg's own answer."""
    try:
        import pwndbg.libc
        import pwndbg.libc.glibc

        return bool(pwndbg.libc.glibc.check_safe_linking(pwndbg.libc.version()))
    except Exception:  # noqa: BLE001
        return True  # every current distro


def _next_of(ch: dict, user: int, lo: int, hi: int, safe: bool) -> None:
    """A free chunk's next pointer: the raw word, and the real value (safe-linking undone for
    tcache/fastbin since glibc 2.32: stored = real ^ (address of the field >> 12))."""
    w = api.ptrsize()
    raw = _q(user)
    if raw is None:
        return
    ch["fd_raw"] = api.hx(raw)
    status = ch["status"]
    if status in ("tcache", "fast"):
        # The field is at the user pointer for both: tcache_entry.next / malloc_chunk.fd.
        real = raw ^ (user >> 12) if safe else raw
        ch["mangled"] = safe and raw != 0
        ch["fd"] = api.hx(real)
        if real:
            # tcache links user pointers (tcache_entry*); fastbins link chunk headers.
            ch["next"] = api.hx(real - 2 * w if status == "tcache" else real)
            if real % (2 * w):
                ch["bad"] = (f"next {api.hx(real)} is not {2 * w}-byte aligned: the malloc() that reaches it "
                             "aborts (\"unaligned tcache chunk detected\" / \"unaligned fastbin chunk\")")
            elif not _in_heap(real, lo, hi):
                ch["next_out"] = True  # outside the heap: a poisoned pointer (malloc will return it)
    elif status in ("unsorted", "small", "large"):
        bk = _q(user + w)
        ch["fd"], ch["bk"] = api.hx(raw), api.hx(bk)
        if raw and _in_heap(raw, lo, hi):
            ch["next"] = api.hx(raw)


def count(b: dict | None, name: str, size: str) -> int:
    rows = ((b or {}).get("bins") or {}).get(name) or []
    return next((r["count"] for r in rows if r["size"] == size), 0)


@on_stop("heapmap", order=92, budget_ms=300, lazy=True)
def heapmap_slice(ctx: StopContext) -> dict:
    bins = api.heap_bins()
    if bins.get("state") != "ok":
        return bins
    walk = api.heap_chunks(0, 3000, bins)
    w = api.ptrsize()
    lo, hi = int(walk["heap"]["start"], 16), int(walk["heap"]["end"], 16)
    member: dict[str, list] = {}
    problems: list[dict] = []
    safe = safe_linking()
    starts = {c["addr"] for c in walk["chunks"]}
    for name, rows in bins["bins"].items():
        for row in rows:
            seen = set()
            for i, c in enumerate(row["chunks"]):
                where = f"{name}[{row['size']}]"
                if c in seen:
                    problems.append({"kind": "double free", "chunk": c, "detail": f"{c} appears twice in {where}: freed twice"})
                seen.add(c)
                member.setdefault(c, []).append({"bin": name, "size": row["size"], "index": i})
            real = [c for c in row["chunks"] if c in starts]
            if name == "tcache" and row["count"] > len(real):
                problems.append({"kind": "broken chain", "chunk": real[-1] if real else None,
                                 "detail": f"tcache[{row['size']}] counts {row['count']} chunks but the chain reaches {len(real)}: "
                                           f"a next pointer leads outside the chunk list, so the rest are lost (or it's a poisoned target)"})
            if row["corrupted"]:
                problems.append({"kind": "corrupted bin", "chunk": None, "detail": f"{name}[{row['size']}] is corrupted (glibc's own checks would fail)"})
    for c, ms in member.items():
        if len({m["bin"] for m in ms}) > 1:
            problems.append({"kind": "double free", "chunk": c, "detail": f"{c} is in {' and '.join(sorted({m['bin'] for m in ms}))} at once"})
    for ch in walk["chunks"]:
        a = int(ch["addr"], 16)
        user = a + 2 * w
        ch["user"] = api.hx(user)
        ch["bins"] = member.get(ch["addr"], [])
        try:
            data = api.read_mem(user, 16) if ch["status"] != "top" else b""
        except Exception:  # noqa: BLE001
            data = b""
        ch["preview"] = data.hex(" ") if data else ""
        ch["ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        if ch["status"] not in ("used", "top"):
            _next_of(ch, user, lo, hi, safe)
            if ch.get("bad"):
                problems.append({"kind": "misaligned next", "chunk": ch["addr"], "detail": ch["bad"]})
    # What changed since the last stop: frees, mallocs, moves between bins, new and merged chunks.
    pid = api.pid()
    if pid != _HIST_PID["pid"]:
        HISTORY.clear()
        _HIST_PID["pid"] = pid
    prev = {c["addr"]: c["status"] for c in ((ctx.prev or {}).get("chunks") or [])} if ctx.prev and ctx.prev.get("state") == "ok" else {}
    if prev:
        events = []
        now = {c["addr"]: c for c in walk["chunks"]}
        for addr, c in now.items():
            before, after = prev.get(addr), c["status"]
            if after == "top" or before == "top" and after == "top":
                continue
            if before is None:
                events.append({"kind": "malloc" if after == "used" else "new", "chunk": addr, "size": c["size"], "to": after})
            elif before != after:
                kind = "free" if before == "used" else "malloc" if after == "used" else "move"
                if kind == "malloc" and before in ("tcache", "fast") and count(bins, before, c["size"]) >= count(ctx.prev, before, c["size"]):
                    kind = "lost"  # the bin didn't shrink: it fell off a broken (poisoned) chain, nobody malloc'd it
                bin_ = c["bins"][0] if c["bins"] else None
                events.append({"kind": kind, "chunk": addr, "size": c["size"], "from": before, "to": after,
                               "bin": f"{bin_['bin']}[{bin_['size']}]" if bin_ else None})
        for addr, st in prev.items():
            if addr not in now and st != "top":
                events.append({"kind": "merged", "chunk": addr, "from": st})
        if events:
            HISTORY.appendleft({"stop_id": ctx.stop_id, "events": events})
    return {"state": "ok", "heap": walk["heap"], "chunks": walk["chunks"], "total": walk["total"], "ptr": w,
            "problems": problems, "history": list(HISTORY), "safe_linking": safe, "warning": walk["warning"], "bins": bins["bins"]}
