# Control-flow graph

## Opening it

- **In the Disassembly panel:** press **Space** (panel focused) or the `graph` button in its header. Space again returns to the listing; **Alt+Z** makes it full-screen.
- **As a window:** Ctrl+K → `graph` follows pc; `graph <function>` opens that function.
- **Clicking a call** (`call 0x401156 <insert>`) shows that function's graph. Esc goes back, as in the listing.

## Reading it

| In the graph | Meaning |
|---|---|
| box | a basic block; the first carries the function's name, the others `loc_<address>` |
| green arrow | conditional jump **taken** |
| red arrow | its **fall-through** (not taken) |
| blue arrow | unconditional `jmp` |
| grey arrow | straight into the next block |
| dashed | goes back up: a **loop** |
| highlighted box, ► row | where pc is |
| `jg: will jump` / `falls through` in the bar | pc is on a conditional jump. pwndbg evaluated it with the current flags, so the edge it will take is bold and animated, and the other is dimmed |

| Key / mouse | |
|---|---|
| drag the background, scroll (⇧+scroll sideways) | pan |
| Ctrl+wheel (around the cursor), `+` / `−` | zoom |
| `0` | fit the whole graph |
| `.` | go to pc's block |
| `follow pc` (on by default) | keep pc's block in view while stepping; it pans smoothly only when pc leaves the view |
| double-click a row | toggle a breakpoint there |

- **Your view is remembered** per function and per place (the panel, each window). Going graph → listing → graph, full-screen and back, or minimizing a Graph window comes back exactly where you were. A function you haven't viewed yet opens centred on pc.
- Ctrl+scroll and touchpad pinch zoom only the graph, never the page.

## How the blocks are found

The graph comes from **recursive descent**: decoding starts at the function's start and follows every branch target. There's no linear sweep, so it works on **stripped** code with no function bounds (it stays inside the code mapping and stops at other named functions, which count as tail calls), and data between functions doesn't confuse it.

- Blocks start at branch targets and right after branches.
- A call to a function that never returns (`exit`, `__stack_chk_fail`, `abort`, `__assert_fail`, …) ends a block.
- Indirect jumps (`jmp rax`, switch tables) are marked "indirect jump"; their targets aren't known statically.
- Up to 2000 instructions; the bar says "truncated" beyond that.
