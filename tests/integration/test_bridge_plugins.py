"""M4 plugins: loading, error isolation, hot reload, template, pinned commands, and the
linked-list plugin (debug info and raw memory)."""

import os
import shutil
import textwrap
import time

import pytest

from .gdb_pty import RpcError, is_slice

USER = os.environ["ITTERASSHAI_USER_PLUGINS"]


@pytest.fixture(autouse=True)
def clean_user_dir():
    def wipe():
        for f in os.listdir(USER):
            p = os.path.join(USER, f)
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    wipe()
    yield
    wipe()


def write(name, body):
    path = os.path.join(USER, name)
    with open(path, "w") as f:
        f.write(textwrap.dedent(body))
    return path


def view(c, name, params, since=None):
    c.call("plugins.set_params", view=name, params=params)
    n = len(c.notes) if since is None else since
    c.call("slices.want", slice=name, on=True)
    _, m = c.wait_note(lambda x: x["method"] in ("state.update", "state.error") and x["params"]["slice"] == name, since=n, timeout=15)
    return m["params"]


def at_checkpoint(bridge, binary="lists"):
    b = bridge(binary)
    c = b.client()
    b.gdb.cmd("break checkpoint")
    b.gdb.cmd("run", timeout=60)
    c.wait_note(is_slice("vmmap"))
    return b, c


def test_linked_list_with_debug_info(bridge):
    b, c = at_checkpoint(bridge)
    g = view(c, "linked_list", {"head": "head", "links": "auto"})["data"]
    assert g["kind"] == "graph" and len(g["nodes"]) == 5 and "links: next" in g["note"]
    assert [f["value"] for f in g["nodes"][0]["fields"] if f["name"] == "tag"] == ['"n1"']
    d = view(c, "linked_list", {"head": "dhead"})["data"]
    assert {e["label"] for e in d["edges"]} == {"next", "prev"} and all(e["back"] for e in d["edges"] if e["label"] == "prev")
    t = view(c, "linked_list", {"head": "root"})["data"]
    assert len(t["nodes"]) == 6 and {e["label"] for e in t["edges"]} == {"left", "right"}
    r = view(c, "linked_list", {"head": "ring"})["data"]
    assert "cycle!" in r["note"]
    # The next stop changes head->next->val: that field is marked changed.
    view(c, "linked_list", {"head": "head"})
    n = len(c.notes)
    b.gdb.cmd("continue", timeout=30)
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "linked_list", since=n, timeout=15)
    changed = [(nd["title"], f["name"]) for nd in m["params"]["data"]["nodes"] for f in nd["fields"] if f.get("changed")]
    assert len(changed) == 1 and changed[0][1] == "val"


def test_linked_list_raw_memory_guesses_next(bridge):
    b, c = at_checkpoint(bridge, "lists_nodbg")
    g = view(c, "linked_list", {"head": "*(long*)&head", "links": "auto"})["data"]
    assert len(g["nodes"]) == 5 and "links at +0x8" in g["note"]
    g2 = view(c, "linked_list", {"head": "*(long*)&root", "links": "0,8"})["data"]  # a tree by offsets
    assert len(g2["nodes"]) == 6


def test_broken_plugin_is_isolated(bridge):
    write("broken.py", "import nope_not_a_module\n")
    write("raises.py", """
        from itterasshai.plugin import view, table
        @view("boom", title="Boom")
        def boom(ctx, params):
            raise RuntimeError("kaboom")
    """)
    b, c = at_checkpoint(bridge)
    st = {p["name"]: p for p in c.call("plugins.list")["plugins"]}
    assert st["broken"]["ok"] is False and "ModuleNotFoundError" in st["broken"]["error"]
    assert st["raises"]["ok"] is True and st["linked_list"]["ok"] is True
    e = view(c, "boom", {})
    assert "kaboom" in e["error"] and "Traceback" in e["traceback"]
    assert view(c, "linked_list", {"head": "head"})["data"]["kind"] == "graph"  # others unaffected
    assert "ERR broken" in b.gdb.cmd("itt plugins")


def test_hot_reload_on_save_and_delete(bridge):
    b, c = at_checkpoint(bridge)
    n = len(c.notes)
    path = write("hot.py", """
        from itterasshai.plugin import view, text
        @view("hot", title="Hot")
        def hot(ctx, params):
            return text("version 1")
    """)
    c.wait_note(lambda x: x["method"] == "plugins.changed" and "hot" in x["params"]["changed"], since=n, timeout=10)
    assert view(c, "hot", {})["data"]["text"] == "version 1"
    time.sleep(1.1)  # a new mtime
    n = len(c.notes)
    with open(path, "w") as f:
        f.write("from itterasshai.plugin import view, text\n@view('hot', title='Hot')\ndef hot(ctx, params):\n    return text('version 2')\n")
    _, m = c.wait_note(lambda x: x["method"] == "state.update" and x["params"]["slice"] == "hot" and x["params"]["data"]["text"] == "version 2", since=n, timeout=10)
    n = len(c.notes)
    os.remove(path)
    _, m = c.wait_note(lambda x: x["method"] == "plugins.changed" and "itt_plugins.hot" in x["params"]["changed"], since=n, timeout=10)
    assert "hot" not in [v["name"] for v in m["params"]["views"]]


def test_new_plugin_from_template(bridge):
    b, c = at_checkpoint(bridge)
    r = c.call("plugins.new", name="my_view")
    assert r["path"] == os.path.join(USER, "my_view.py") and os.path.exists(r["path"])
    c.wait_note(lambda x: x["method"] == "plugins.changed" and "my_view" in x["params"]["changed"], timeout=10)
    out = view(c, "my_view", {"count": "4"})["data"]
    assert out["kind"] == "table" and len(out["rows"]) == 4
    with pytest.raises(RpcError):
        c.call("plugins.new", name="my_view")  # never overwrites
    with pytest.raises(RpcError):
        c.call("plugins.new", name="../evil")


def test_pinned_command(bridge):
    b, c = at_checkpoint(bridge)
    r = c.call("cmd.capture", command="vmmap")
    assert r["error"] is None and "lists" in r["output"]
    with pytest.raises(RpcError):
        c.call("cmd.capture", command="ni")  # would step at every stop


def test_linked_list_on_a_stripped_binary_explains_and_suggests(bridge):
    """No symbols: `head` can't be evaluated. Instead of a traceback, say why and offer the
    globals that point into the heap (where a list head lives)."""
    b = bridge("lists_stripped")
    c = b.client()
    b.gdb.cmd("starti", timeout=60)
    b.gdb.cmd("break puts", timeout=30)  # checkpoint() calls puts; no symbols for checkpoint itself
    b.gdb.cmd("continue", timeout=60)
    c.wait_note(is_slice("vmmap"))
    p = view(c, "linked_list", {"head": "head"})
    assert "error" not in p, p.get("error")
    g = p["data"]
    assert g["nodes"] == [] and "no symbols (stripped)" in g["note"]
    cands = g["suggest"]["values"]
    assert g["suggest"]["param"] == "head" and len(cands) >= 4  # head, dhead, root, ring (+ maybe more)
    sizes = []
    for cand in cands[:4]:
        sizes.append(len(view(c, "linked_list", {"head": cand["value"], "links": "auto"})["data"]["nodes"]))
    assert 5 in sizes  # one of them is the 5-node list


def test_linked_list_unmangles_safe_linked_tcache_pointers(bridge):
    """Freed chunks' `next` is stored as real ^ (field address >> 12) (glibc 2.32+): the viewer
    follows the real pointer, ends at the mangled NULL, and labels tcache's key."""
    b, c = at_checkpoint(bridge, "tcache")
    pages = [int(b.gdb.cmd(f"p/x (long)pages[{i}]").split("=")[1].split()[0], 16) for i in range(3)]
    g = view(c, "linked_list", {"head": "*(long*)&pages[2]", "links": "auto"})["data"]
    assert [int(n["id"], 16) for n in g["nodes"]] == [pages[2], pages[1], pages[0]]  # LIFO: freed 0, 1, 2
    first = g["nodes"][0]["fields"][0]
    assert first["mangled"] and "safe-linking" in first["value"] and first["target"] == hex(pages[1])
    last = g["nodes"][-1]["fields"][0]
    assert last["mangled"] and last["target"] is None and "NULL" in last["value"]
    assert all(any(f["name"] == "key" for f in n["fields"]) for n in g["nodes"])
    assert "safe-linking" in g["note"]
    # The Heap view's tcache bin is the same three chunks, as chunk addresses (user ptr - 0x10).
    heap = c.call("slices.want", slice="heap", on=True)
    _, m = c.wait_note(is_slice("heap"))
    t = next(r for r in m["params"]["data"]["bins"]["tcache"] if r["count"] == 3)
    assert [int(x, 16) + 0x10 for x in t["chunks"]] == [pages[2], pages[1], pages[0]]
