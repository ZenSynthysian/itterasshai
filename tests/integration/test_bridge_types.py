"""Arrays and structs: value trees (debug info), and your own C types for stripped binaries."""

from .gdb_pty import RpcError, is_slice

import pytest

NODE = "struct node { long val; struct node *next; char tag[8]; };\n"


def at_checkpoint(bridge, binary):
    b = bridge(binary)
    c = b.client()
    b.gdb.cmd("starti", timeout=60)
    b.gdb.cmd("break puts")
    b.gdb.cmd("continue", timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def kids(n):
    return {ch["name"]: ch for ch in n.get("children", [])}


def test_struct_tree_with_debug_info(bridge):
    b, c = at_checkpoint(bridge, "lists")
    t = c.call("inspect.eval", expr="*head")["tree"]
    k = kids(t)
    assert t["kind"] == "struct" and (k["val"]["offset"], k["next"]["offset"], k["tag"]["offset"]) == (0, 8, 16)
    assert k["val"]["value"] == "10" and k["tag"]["value"] == '"n1"' and k["next"]["kind"] == "pointer"
    t = c.call("inspect.eval", expr="head", expanded=["*/next"])["tree"]  # a pointer opens its target
    nxt = kids(kids(t)["*head"])["next"]
    assert kids(kids(nxt)["*next"])["val"]["value"] == "20"
    arr = c.call("inspect.eval", expr="*(long*)&head", **{"as": "long[100]"}, limit=8)["tree"]
    assert arr["count"] == 100 and len(arr["children"]) == 8 and arr["more"] == 92
    with pytest.raises(RpcError):
        c.call("inspect.eval", expr="no_such_thing")


def test_your_own_types_on_a_stripped_binary(bridge):
    b, c = at_checkpoint(bridge, "lists_stripped")
    bad = c.call("types.define", source="struct bad { int x }\n")
    assert not bad["ok"] and bad["errors"][0]["line"] == 1
    ok = c.call("types.define", source=NODE + "typedef struct { int a, b; } pair_t;\n")
    assert ok["ok"] and set(ok["types"]) == {"struct node", "pair_t"}
    t = c.call("inspect.eval", expr="*(long*)0x404030", **{"as": "struct node"}, expanded=["next"])["tree"]
    assert kids(t)["tag"]["value"] == '"n1"' and kids(kids(kids(t)["next"])["*next"])["val"]["value"] == "20"
    two = c.call("inspect.eval", expr="*(long*)0x404030", **{"as": "struct node[2]"}, expanded=["1"])["tree"]
    # Element [1] starts 0x18 bytes on: on the heap that's the next chunk's size field (0x21),
    # since the nodes are 0x20 apart. Exactly what "array of struct node" means.
    assert two["children"][1]["offset"] == 24 and kids(two["children"][1])["val"]["value"] == "33"
    assert "No symbol matches" in b.gdb.cmd("info symbol 0")  # the types brought no symbols
    # The Linked list viewer uses them too: real field names on a stripped binary.
    c.call("plugins.set_params", view="linked_list", params={"head": "(struct node *)*(long*)0x404030", "links": "auto"})
    n = len(c.notes)
    c.call("slices.want", slice="linked_list", on=True)
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "linked_list", since=n)
    g = m["params"]["data"]
    assert len(g["nodes"]) == 5 and "links: next" in g["note"] and g["nodes"][0]["fields"][0]["name"] == "val"
    # Replacing the set works (the old one is unloaded).
    assert c.call("types.define", source="struct node { long v2; };\n")["ok"]
    t = c.call("inspect.eval", expr="*(long*)0x404030", **{"as": "struct node"})["tree"]
    assert list(kids(t)) == ["v2"]
