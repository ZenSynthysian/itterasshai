# Variables, Inspect and your own types

## The Variables window (Ctrl+K → `vars`)

### Frame

Rows run from high addresses to low, the way the stack is laid out:

| Row | Shows |
|---|---|
| saved rip | where the return address is stored, and where it returns to (click it to open that function) |
| saved rbp | its slot |
| each local, argument and buffer | type, `rbp-0x20`-style offset, address range `[start, end)`, size, **→ ret** (bytes from the start of the variable to the saved rip: your overflow offset), current value |

- **With debug info:** real names, types and values from GDB (`buf`, `char [40]`, …). Arguments are marked.
- **Without debug info** (most CTF binaries): slots are inferred from the function's `[rbp-X]` / `[rsp+X]` operands and named IDA-style (`var_20`). A slot used with `lea` is treated as a buffer, sized up to the next slot. The window says the layout is inferred.
- **Overflow hints.** Calls to `read`, `gets`, `fgets`, `strcpy`, `memcpy`, `scanf` and similar are matched to the buffer they write into, using the registers loaded before the call. For example: *read at 0x400744 writes 0x38 bytes into var_20 (0x20 bytes): 0x18 past its end · reaches the saved rip at var_20+0x28 (offset 40)*.
- Values that changed since the last stop flash.

### Other functions

- Click a frame in **Backtrace**, or use the selector in the window: you see that frame's live locals, read from its own registers.
- **Another function…** or Ctrl+K → `vars <function>` shows any function. If it's on the stack you get live values; otherwise its **static layout** (offsets, sizes, distance to the saved rip, overflow hints) from debug info or the disassembly.

### Where each variable is used

- The `used` column (e.g. `3×`) expands into the instructions that touch the variable: read, write, read+write, or address taken. With debug info, each also has its source line.
- Click a use to jump the Disassembly (listing or graph) to that instruction.
- Globals list their uses within the shown function.

### Globals

- The binary's data symbols, each with its section (`.data`, `.bss`, …), `[start, end)` range, size and value. Pointer-sized values show pwndbg's chain.
- A header line gives the ranges of `.data`, `.bss`, `.rodata` and `.got.plt`.
- C runtime symbols (`__dso_handle`, `completed.0`, …) are hidden unless you tick the box.

The window only costs time while it's open.

### Limits

- Inferred layouts are a best guess: a buffer's size is the gap to the next slot the code touches, so padding counts in, and functions without a frame pointer only get `rsp`-relative slots.
- Overflow hints follow simple `lea`/`mov` sequences in the binary's own code. A buffer passed through other registers or memory isn't matched.

## Inspect: structs and arrays (Ctrl+K → `inspect <expr> [as <type>]`, or ⊕ on a Variables row)

- Values are shown as a tree: fields with offsets, array elements (64 at a time, then "+N more"), and pointers you expand to follow.
- Values update at every stop and flash when they change.

## Your own C types (Inspect → **Types**)

For binaries without debug info, write the structs yourself:

```c
struct item {
    long size;
    char *name;
    struct item *next;
};
```

- Structs, unions, typedefs and bitfields are compiled with gcc and loaded into GDB.
- Use them in `inspect $rdi as struct item`, in casts anywhere, and in the [linked-list viewer](plugins.md#shipped-linked-list--tree-viewer).
- They're saved per binary and loaded again in each new session.
