# ROP chain view

The Stack panel reads the stack as a ROP chain when a `ret` is about to pop a gadget: links get `⛓` labels, and a **chain** chip opens the full view (also Ctrl+K → `rop chain`).

| Link | Shown as |
|---|---|
| gadget | its instructions up to `ret` (at most 6, with no calls or jumps), and for each `pop reg` the value it loads, with symbol and string: `rdi ← 0x404050 <shell> "/bin/sh"` |
| function | a symbol's start or a PLT stub, shown as a call with its arguments from the registers the chain set so far: `puts@plt(rdi=0x404050 "/bin/sh")`. A call clobbers the argument registers, so the next call starts with them unknown. On i386 the arguments are the stack slots after the return address |
| `ret` alone | stack alignment |

- **When it looks:** only when pc is at a `ret`, or while you're stepping through a chain it found. A value right after a `call` instruction is a return address, not a gadget, so those aren't decoded. Gadgets are decoded once per process, so normal debugging pays nothing.
- **Progress:** while you step, links behind rsp are ✓, the one pc is in is "◀ pc", and the next one is marked.

To find gadgets in the first place, see [recon](recon.md#gadgets).
