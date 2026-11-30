"""Linked list / tree viewer: follow pointers from a head and draw the nodes as boxes and arrows.

With debug info, `head` can be any expression of a struct pointer (`head`, `list->first`, `$rdi`
cast to a type): the fields that point to the same struct type (next, prev, left, right) are the
links, and the boxes show the real field names and values.

Without debug info, give an address (`0x4052a0`, `$rdi`, `*(long*)&head`) and the link offsets in
bytes (`8`, or `0,8` for a tree); `auto` guesses the first field that points to another node of
the same shape. Boxes then show the first few 8-byte words.

This file is also the example for writing plugins: see itterasshai/plugin.py.
"""

from __future__ import annotations

import gdb

from itterasshai.plugin import api, graph, node, param, suggest, view

MAX_NODES = 200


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


def _readable(addr: int) -> bool:
    if addr < 0x1000:
        return False
    try:
        api.read_mem(addr, 8)
        return True
    except Exception:  # noqa: BLE001
        return False


def _short(v: gdb.Value) -> str:
    t = v.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_ARRAY and t.target().strip_typedefs().sizeof == 1:  # char[N]: as a C string
        try:
            raw = bytes(int(v[i]) & 0xFF for i in range(t.sizeof))
            return '"' + raw.split(b"\0", 1)[0].decode(errors="replace") + '"'
        except gdb.error:
            pass
    try:
        s = v.format_string(styling=False, max_elements=8, repeat_threshold=4, symbols=False)
    except gdb.error as e:
        s = f"<{e}>"
    return s if len(s) <= 40 else s[:37] + "…"


# ---------------------------------------------------------------- typed (debug info)

def _typed(ptr: gdb.Value, links: list[str] | None, limit: int):
    T = ptr.type.strip_typedefs().target().strip_typedefs()
    ptr_t = T.pointer()
    link_fields = [f.name for f in T.fields() if f.type.strip_typedefs().code == gdb.TYPE_CODE_PTR
                   and f.type.strip_typedefs().target().strip_typedefs() == T]
    if links:
        link_fields = [f for f in link_fields if f in links] or [f for f in links if f in [x.name for x in T.fields()]]
    order, seen, edges = [], set(), []
    queue = [int(ptr)]
    nodes = {}
    while queue and len(order) < limit:
        a = queue.pop(0)
        if a in seen or not _readable(a):
            continue
        seen.add(a)
        order.append(a)
        val = gdb.Value(a).cast(ptr_t).dereference()
        fields = []
        for f in T.fields():
            fv = val[f.name]
            if f.name in link_fields:
                t = int(fv)
                fields.append({"name": f.name, "value": api.hx(t) if t else "NULL", "target": api.hx(t) if t else None, "link": True})
                if t:
                    edges.append({"from": api.hx(a), "to": api.hx(t), "label": f.name})
                    if t not in seen:
                        queue.append(t)
            else:
                fields.append({"name": f.name, "value": _short(fv)})
        nodes[a] = node(api.hx(a), f"{T.name or 'node'} @ {api.hx(a)}", fields, subtitle=api.kind_of_page(api.page_of(a)))
    return order, nodes, edges, link_fields, f"{T.name or 'struct'} (debug info) · links: {', '.join(link_fields) or 'none'}"


# ---------------------------------------------------------------- untyped (raw memory)

def _link(field_addr: int, v: int, region: str) -> tuple[int, bool]:
    """Where a link field really points: (target, mangled). glibc's safe-linking (2.32+) stores
    tcache/fastbin `next` pointers as real ^ (address of the field >> 12), so a freed chunk's
    pointer looks like garbage (e.g. 0x4056a5). A NULL end is stored as field_addr >> 12."""
    if v == 0:
        return 0, False
    if v % 8 == 0 and _readable(v) and api.kind_of_page(api.page_of(v)) == region:
        return v, False
    d = v ^ (field_addr >> 12)
    if d == 0:
        return 0, True
    if d % 16 == 0 and _readable(d) and api.kind_of_page(api.page_of(d)) == region:
        return d, True
    return v, False


def _guess_offset(head: int, words: int) -> int | None:
    """The first word in the head node that points (directly or safe-linked) to readable memory
    of the same kind, whose target also has a pointer-or-NULL at that offset: a plausible `next`."""
    region = api.kind_of_page(api.page_of(head))
    for k in range(words):
        try:
            v = int.from_bytes(api.read_mem(head + 8 * k, 8), "little")
        except Exception:  # noqa: BLE001
            return None
        t, _ = _link(head + 8 * k, v, region)
        if t and t != head and _readable(t):
            nv = int.from_bytes(api.read_mem(t + 8 * k, 8), "little")
            n, _ = _link(t + 8 * k, nv, region)
            if n == 0 or _readable(n):
                return 8 * k
    return None


def _untyped(head: int, offsets: list[int] | None, words: int, limit: int):
    if offsets is None:
        g = _guess_offset(head, words)
        offsets = [g] if g is not None else []
    words = max(words, max(offsets, default=0) // 8 + 1)
    region = api.kind_of_page(api.page_of(head))
    order, seen, edges, nodes = [], set(), [], {}
    mangled_any = False
    queue = [head]
    while queue and len(order) < limit:
        a = queue.pop(0)
        if a in seen or not _readable(a):
            continue
        seen.add(a)
        order.append(a)
        fields = []
        for k in range(words):
            try:
                v = int.from_bytes(api.read_mem(a + 8 * k, 8), "little")
            except Exception:  # noqa: BLE001
                break
            name = f"+{8 * k:#x}"
            if 8 * k in offsets:
                t, mangled = _link(a + 8 * k, v, region)
                mangled_any |= mangled
                shown = (f"{api.hx(v)} → {api.hx(t) if t else 'NULL'} (safe-linking)" if mangled
                         else api.hx(v) if v else "NULL")
                fields.append({"name": name, "value": shown, "target": api.hx(t) if t else None, "link": True, "mangled": mangled})
                if t:
                    edges.append({"from": api.hx(a), "to": api.hx(t), "label": name})
                    if t not in seen:
                        queue.append(t)
            else:
                raw = v.to_bytes(8, "little")
                txt = raw.rstrip(b"\0")
                pretty = txt.decode() if len(txt) >= 2 and all(32 <= b < 127 for b in txt) else None
                fields.append({"name": name, "value": f"{api.hx(v)}" + (f'  "{pretty}"' if pretty else f"  ({v})" if v < 1 << 20 else "")})
        nodes[a] = node(api.hx(a), api.hx(a), fields, subtitle=api.kind_of_page(api.page_of(a)))
    # A safe-linked list at +0x0 is a tcache bin: +0x8 is tcache's "key" (same in every entry).
    if mangled_any and offsets == [0] and len(order) > 0:
        keys = {next((f["value"] for f in nodes[x]["fields"] if f["name"] == "+0x8"), None) for x in order}
        if len(keys) == 1 and None not in keys:
            for x in order:
                for f in nodes[x]["fields"]:
                    if f["name"] == "+0x8":
                        f["name"] = "key"
                        f["value"] = f["value"].split()[0] + "  tcache key"
    desc = f"raw memory · links at {', '.join(f'+{o:#x}' for o in offsets) or 'none found'}"
    if mangled_any:
        desc += " · safe-linking: pointers unmangled (freed chunks: tcache/fastbin)"
    return order, nodes, edges, offsets, desc


def head_candidates(limit: int = 12) -> list[dict]:
    """Globals of the binary (.data/.bss, symbols or not) that hold a pointer into the heap:
    in a stripped binary, that's where a list's head lives."""
    base = api.load_base()
    out: list[dict] = []
    for sec in api._elf_tables()["sections"]:
        if sec["name"] not in (".data", ".bss"):
            continue
        lo, hi = sec["start"] + base, min(sec["end"] + base, sec["start"] + base + 0x10000)
        lo = (lo + 7) & ~7
        try:
            blob = api.read_mem(lo, hi - lo)
        except Exception:  # noqa: BLE001
            continue
        for off in range(0, len(blob) - 7, 8):
            v = int.from_bytes(blob[off:off + 8], "little")
            if v and api.kind_of_page(api.page_of(v)) == "heap":
                at = lo + off
                sym = api.symbol(at)
                out.append({"value": f"*(long*){api.hx(at)}",
                            "label": f"{sym or sec['name']} {api.hx(at)} → heap {api.hx(v)}"})
                if len(out) >= limit:
                    return out
    return out


def _help(expr: str, why: str) -> dict:
    cands = head_candidates()
    tip = ("pick a global that points into the heap below, or " if cands else "")
    return graph([], [], note=f"{why} — {tip}enter an address or register: 0x4052a0, $rdi, *(long*)0x404060.",
                 suggest=suggest("head", cands, "Globals pointing into the heap") if cands else None)


@view("linked_list", title="Linked list", description="follow pointers from a head: lists, doubly linked lists, trees",
      params=[param("head", "head", "head", "expression: head, $rdi, list->first, 0x4052a0"),
              param("links", "links", "auto", "auto, field names (next,prev) or byte offsets (8 or 0,8)"),
              param("words", "words", "4", "8-byte words shown per node without debug info"),
              param("max", "max nodes", "64")])
def linked_list(ctx, params):
    expr = str(params.get("head") or "").strip()
    if not expr:
        return _help(expr, "Enter the head of the list above")
    limit = max(1, min(int(params.get("max") or 64), MAX_NODES))
    words = max(1, min(int(params.get("words") or 4), 32))
    links_s = str(params.get("links") or "auto").strip()
    try:
        v = _eval(expr)
    except gdb.error as e:
        msg = str(e).split("\n")[0]
        if "No symbol table" in msg:
            msg = f"“{expr}” is a name, but this binary has no symbols (stripped)"
        elif "No symbol" in msg:
            msg = f"No symbol “{expr}” in this binary"
        return _help(expr, msg)
    t = v.type.strip_typedefs()
    if t.code == gdb.TYPE_CODE_STRUCT:
        v, t = v.address, v.address.type.strip_typedefs()
    typed = t.code == gdb.TYPE_CODE_PTR and t.target().strip_typedefs().code == gdb.TYPE_CODE_STRUCT
    head = int(v) & api.ptrmask()
    if head == 0:
        return graph([], [], note=f"{expr} is NULL: the list is empty (nothing added yet?).")
    if not _readable(head):
        return _help(expr, f"{expr} = {api.hx(head)} isn't readable memory")
    if typed:
        links = None if links_s == "auto" else [x.strip() for x in links_s.split(",") if x.strip()]
        order, nodes, edges, _, desc = _typed(v, links, limit)
    else:
        offsets = None if links_s == "auto" else [int(x, 0) for x in links_s.split(",") if x.strip()]
        order, nodes, edges, _, desc = _untyped(head, offsets, words, limit)

    # Back edges (cycles, prev pointers) and what changed since the last stop.
    pos = {api.hx(a): i for i, a in enumerate(order)}
    for e in edges:
        e["back"] = e["to"] in pos and pos[e["to"]] <= pos[e["from"]]
        e["missing"] = e["to"] not in pos
    prev = {n["id"]: n for n in ((ctx.prev or {}).get("nodes") or [])}
    out = []
    for i, a in enumerate(order):
        n = nodes[a]
        old = prev.get(n["id"])
        if old is None and prev:
            n["tone"] = "accent"  # new since the last stop
        elif old is not None:
            before = {f["name"]: f["value"] for f in old["fields"]}
            for f in n["fields"]:
                f["changed"] = f["name"] in before and before[f["name"]] != f["value"]
        if i == 0:
            n["subtitle"] = f"head · {n['subtitle']}"
        out.append(n)
    cycle = any(e["back"] and e["label"] not in ("prev",) for e in edges)
    note = f"{len(out)} node{'s' if len(out) != 1 else ''} · {desc}"
    if len(out) >= limit and any(e["missing"] for e in edges):
        note += f" · stopped at {limit} (max nodes)"
    if cycle:
        note += " · cycle!"
    cands = head_candidates()  # quick switching between lists (cheap: reads .data/.bss once)
    return graph(out, edges, layout="auto", note=note,
                 suggest=suggest("head", cands, "Globals pointing into the heap") if cands else None)
