# Heap

The **Heap** tab (next to Memory) shows the bins as pointer chains and the chunk list. It's only computed while a Heap view is visible.

## Heap map (Ctrl+K → `heap map`, or **map ⤢** on the Heap tab)

- **Every chunk in address order**, with heights on a log scale of the chunk's size.
  - Colours: in use, tcache/fastbin, unsorted/small/large, top (dashed).
  - Each row shows the size, the flags (P = prev in use, M = mmapped, A = non-main arena), and the bin, with the chunk's position in it.
  - In-use chunks show their first 16 bytes.
- **Free lists:** arrows link each free chunk to the next. Since glibc 2.32, tcache and fastbin next pointers are stored as `real ^ (address of the field >> 12)` (safe-linking).
  - The map shows both values, e.g. `next 0x405415 → 0x405010`.
  - Whether safe-linking applies comes from pwndbg's glibc version check, not from guessing at the value, because a mangled pointer can still land inside the heap.
- **Problems** (in red, above the map):
  - `misaligned next`: the unmangled next isn't 16-byte aligned. The `malloc` that reaches it aborts with "unaligned tcache chunk detected".
  - `broken chain`: a tcache bin counts more chunks than its chain reaches, so a next pointer leads outside the chunk list. Either poisoned on purpose, or corrupted.
  - `double free`: a chunk appears twice in a bin, or in two bins at once.
  - `corrupted bin`: pwndbg's own consistency check failed.
- **Changes** since the previous stop, for the current process: `free → tcache[0x30]`, `malloc … from tcache`, `move` between bins, `merged` (consolidated away), and `lost`. A chunk is `lost` when it left a bin's chain but the bin's count didn't drop: nobody malloc'd it, it became unreachable through a broken chain.
- **chunk / user ptr** switches between chunk addresses (the header, as in pwndbg's `heap` and `bins`) and what `malloc` returned (chunk + 0x10, which is what your program and the linked-list viewer use). The setting is shared with the Heap tab and ⚙ Settings.

## Safe-linking calculator (Heap map → **Safe-linking calc**)

- leaked value + where it's stored → the real pointer, with an alignment check (a wrong address gives a misaligned result);
- leaked value from the **last** entry of a bin, whose real next is NULL → heap base = `leak << 12`. This needs no address;
- poison target + where it's stored → the value to write so that `malloc` returns the target, with a warning if the target isn't 16-byte aligned.

Script snippets (type the name in the editor, or use **Snippets ▾**): `safe_linking` (`protect(pos, ptr)` / `reveal(pos, val)`), `heap_base_tcache`, `tcache_poison`.

## Following a list

The [linked-list viewer](plugins.md#shipped-linked-list--tree-viewer) follows tcache and fastbin chains, undoing safe-linking as it goes.

## Limits

- Only the main `[heap]` mapping is walked; non-main arenas and mmapped chunks aren't listed.
- The Heap tab shows the first 300 chunks.
