# Recon and leak arithmetic

## Checksec and the Binary window

- **Status bar chips** show the binary's protections, e.g. `NX ✓  PIE ✗  Canary ✗  Partial RELRO`. Protections that are off (the interesting ones) are amber; hover a chip to see what it means for an exploit. They're read from the ELF file, so they show before you start the program.
- Click a chip, or Ctrl+K → `binary` / `checksec` / `got` / `libc`, to open the **Binary** window:

| Tab | Shows |
|---|---|
| **Protections** | each protection in attacker terms, e.g. "PIE off: code addresses are fixed, use gadgets and functions without a leak" or "Partial RELRO: the GOT is writable, GOT overwrite works", plus Fortify and RPATH |
| **GOT** | every GOT entry (jump slots and data): slot address, current value and what it points to. State is **lazy** (still points into the PLT), **resolved** (points into libc; the library is named) or **null**. **rw/ro** says whether the slot can be written (Full RELRO → ro). `→` adds `puts_got = 0x601018` to your script (`exe_base + …` for PIE) |
| **Libc** | the leak calculator (below) |
| **one_gadget**, **Which libc?** | see [libc](libc.md) |

### The leak calculator (Libc tab)

1. Pick the libc: the running one, a `libc.so.6` / `libc-2.xx.so` next to the challenge, or any path.
2. Enter the **leak**: `0x7f…`, plain digits (read as decimal, as `%ld`/`%lu` print them), or any expression (`$rax`, `*(long*)0x601018`, `&puts`).
3. Say **which symbol** it is.

You get the **libc base**, then:
- a warning if the base isn't page-aligned (wrong symbol or wrong libc);
- "matches the running libc ✓" or "differs", when a libc is loaded;
- the addresses of `system`, `execve`, `/bin/sh`, `environ`, `__free_hook`, … (add more names below the table).

**→ script** writes `libc_base = leak - 0x960e0`, `system = …`, `binsh = …`.

## Gadgets

Ctrl+K → `gadgets` (needs [ROPgadget](https://github.com/JonathanSalwan/ROPgadget)).

- Searches the gadgets of the binary, the loaded libc, or a bundled libc. Each file is scanned once and cached (a libc takes a second or two).
- The query's `;`-separated parts must appear in order: `pop rdi`, `pop rdi ; ret`, `syscall`, `mov qword ptr`. Exact matches come first, then the shortest. Chips cover the usual ones.
- Addresses on screen are absolute: PIE binaries and libc are rebased on the running process. Before the program runs, or for a bundled libc, you see `+offset`.
- **Script lines stay portable.** For libc and PIE binaries, `→ script` writes `pop_rsi = libc_base + 0x2b46b` (or `exe_base + …`), never this run's absolute address: GDB turns ASLR off, so absolute addresses would silently break on the remote. If the script doesn't define the base yet, `libc_base = 0x7ffff7c00000  # this run only …` is added once, so the script still runs in GDB; for the real target you replace that one line with the leak arithmetic. A non-PIE binary's gadgets stay absolute, because they don't move.
- Keys: `↑↓` select, `↵` copies the address, `Ctrl ↵` adds `pop_rdi = 0x4007e3  # pop rdi ; ret` to the script. Clicking a row copies; `→` adds.

## Watch

Ctrl+K → `watch`, or `watch <expr>`.

- Expressions evaluated at every stop, in GDB syntax (`counter`, `*(long*)($rbp-8)`, `a + b`, `$rax`); bare register names work too (`rsp`, `rbp-8`).
- Pointers show pwndbg's chain. Values that changed since the last stop flash. A bad expression shows its error without affecting the others.
- The list is saved per binary. A new list starts with `$rip`, `$rsp` and `*(long*)$rsp`.
