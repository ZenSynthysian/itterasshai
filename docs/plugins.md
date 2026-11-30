# Writing plugins

A plugin is **one Python file**. Put it in `~/.config/itterasshai/plugins/`. Itterasshai loads it when GDB starts and **reloads it every time you save it**, without restarting GDB or the program. Its window opens from Ctrl+K like any other.

Plugins are Python only: they return data in one of the shapes below and the UI draws it, so writing one needs no JavaScript and no build step.

| Folder | Holds |
|---|---|
| `~/.config/itterasshai/plugins/` | your plugins (they survive reinstalls; a file there overrides a shipped one with the same name) |
| `<repo>/plugins/` | the shipped plugins (`linked_list.py`) |
| `$ITTERASSHAI_PLUGINS` | extra folders, `:`-separated |

The quickest start: Ctrl+K → **Plugins** → type a name → **Create from template**. It writes a working plugin into your folder, and its window can be opened right away.

## The smallest plugin

```python
from itterasshai.plugin import view, table, api

@view("regs_hex", title="Registers (hex)")
def regs_hex(ctx, params):
    return table([{"reg": n, "value": api.hx(v)} for n, v in api.regs() if v is not None])
```

Save it, then Ctrl+K → `registers hex` → ↵.

## The API (`itterasshai/plugin.py`)

| | |
|---|---|
| `@view(name, title=…, description=…, params=[…])` | a window: `fn(ctx, params)` runs at every stop **while the window is open** and returns what to draw |
| `param(name, label, default, help)` | an input field at the top of the window; values arrive in `params` (as strings) and are remembered per view |
| `table(rows, columns=None)` | rows of dicts → a sortable table. Hex strings (`0x401196`) become clickable addresses |
| `text(s)` | text with pwndbg's ANSI colours (mapped to the theme): good for `run("…")` output |
| `graph(nodes, edges, layout="auto")` + `node(id, title, fields, subtitle, tone)` | boxes and arrows, animated. A field with `target` draws an arrow from that row. Edges: `{"from", "to", "label", "back"}`; `back` = dashed (cycles, prev pointers). Layout: `chain`, `tree` or `auto` |
| anything else JSON-able | shown as JSON |
| `suggest(param, values, title)` | clickable chips above any view; clicking one fills that input field and applies it. `values: [{"value", "label"}]`; pass to `graph(..., suggest=…)` or set `result["suggest"]` |
| `ctx.prev` | your previous result, to mark changes (a field with `"changed": True` flashes) |
| `ctx.stop_id`, `ctx.reason` | which stop, and why (breakpoint, signal, …) |
| `api` | helpers over pwndbg: `regs()`, `pc()`, `sp()`, `read_mem(addr, n)`, `telescope(addr, n)`, `vmmap()`, `symbol(addr)`, `resolve(expr)`, `describe_addr(addr)`, `function_bounds(addr)`, `chain_text(v)`, `hx(n)`, `kind_of_page(page_of(a))`, … |
| `run(cmd)` | a GDB/pwndbg command's output, e.g. `run("vis_heap_chunks 4")` |
| `rpc(name)` | a method callable from the UI or from other plugins |
| `on_stop(name)` | a raw slice (no window) |

You can also `import gdb` and `import pwndbg` directly. Prefer `api` where it has what you need: it's the one place that follows pwndbg's internals when they change. Threads you start are safe: Itterasshai makes every thread in GDB's Python block the signals GDB needs (SIGCHLD, SIGINT, …).

## When something goes wrong

- **Import or syntax error:** the Plugins window shows the plugin in red with its traceback, and `itt plugins` in the console lists it as ERR. Every other plugin keeps working. Fix the file and save: it reloads.
- **Exception at a stop:** that view's window shows an error card with the traceback. Nothing else is affected.
- `itt reload` reloads everything; `itt plugins` lists folders, plugins and errors.

## Shipped: linked list / tree viewer

Ctrl+K → **Linked list**. Enter the head and press Enter.

- **With debug info,** any expression of a struct pointer works: `head`, `list->first`, `(struct node*)$rdi`. Fields pointing to the same struct type are the links (`next`, `prev`, `left`/`right`), and the boxes show real field names.
- **Without debug info,** give an address (`*(long*)&head`, `$rdi`, `0x4052a0`). The link offset is guessed (`auto`), or you set it (`8`, or `0,8` for a tree). Your own [C types](variables-and-types.md#your-own-c-types-inspect--types) work here too.
- Arrows start at the link field. `prev` pointers and cycles are dashed arcs, and the note says `cycle!`.
- Chains run left to right and wrap; trees are laid out in layers. Nodes animate when the structure changes, and values changed since the last stop flash.
- Up to `max nodes` nodes (default 64) are followed breadth-first.
- **Freed chunks (tcache / fastbins) work.** Since glibc 2.32 their `next` pointers are *safe-linked*, stored as `real ^ (address of the field >> 12)`, so they look like garbage (e.g. `0x4056a5`). When a link isn't a valid aligned pointer but its unmangled value is, the viewer follows the real one and shows `0x4056a5 → 0x4052a0 (safe-linking)`. A stored `address >> 12` is the mangled NULL that ends the list. In a tcache chain the second word is labelled `key`. A leak of such a pointer gives you the heap address: real = leak ^ (address >> 12), and the last entry's value is the heap address >> 12 itself.
- **Chunk address vs. user pointer:** the Heap panel lists chunks by their header address, as pwndbg does. Your program and this viewer use what `malloc` returned, which is the chunk + 0x10. The Heap panel's **chunk / user ptr** toggle switches between the two.
- **Stripped binaries** have no names, so `head` can't work. Instead of a traceback you get a short explanation, plus chips for every global in `.data`/`.bss` that points into the heap, which is where a list's head lives. Click one to use it (`*(long*)0x404060`).

## Pinned commands (no code)

In Ctrl+K, type `> vis_heap_chunks 6` and press **⇧↵**: the command gets its own window and re-runs at every stop, keeping pwndbg's colours. Commands that move the program (`ni`, `continue`, …) are refused, since they would loop.
