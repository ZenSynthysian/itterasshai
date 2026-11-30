# Format strings (Ctrl+K → `format string`)

## printf calls

Every printf-family call in the binary, with where its format comes from:

- a `.rodata` constant: fine;
- a stack, heap or `.bss` buffer: the bug, in red. The format register is followed backwards (`lea rax, [rip+…]; mov rdi, rax`).

**break here** puts a breakpoint on a flagged call.

## At this call

When the program is stopped at a printf call, you get the format string and every argument slot `%N$p`:

- registers first (x86-64: `%1$`–`%5$`), then the stack;
- each with its value and what it is: **your input** (that gives your offset, e.g. `%8$p`), **canary** (compared with the real canary at `fs:0x28`, so it's exact), libc, binary, stack and heap pointers with symbols;
- chips jump to the first of each kind, and ＋ builds a leak string (`%25$p.%29$p`) that can go into the script.

## Write with %n

- Fill in the offset (prefilled from your input's slot), `where = value` rows (`&target`, `exit@got` and `win` are resolved), the bytes printed before, and the write size.
- It builds the payload with pwntools' `fmtstr_payload`, warns about a `0x0a` (fgets would stop there), and **add to script** inserts the code with the resolved addresses.
- This part needs pwntools in GDB's Python; `itterasshai doctor` checks it.
