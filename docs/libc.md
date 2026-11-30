# Libc: one_gadget and which libc

Both live in the **Binary** window (Ctrl+K → `binary`), next to the leak calculator described in [recon](recon.md#checksec-and-the-binary-window).

## one_gadget, checked live (**one_gadget** tab)

- Runs [one_gadget](https://github.com/david942j/one_gadget) on the loaded libc (or the challenge's bundled one) and checks every condition against the registers and memory **at this stop**. Each gadget shows ✓ when all its conditions hold now, ✗ when one fails (and which), or ? when a condition couldn't be read.
- **Use it** by stopping where you'd jump: the `ret` of your overflow, the call through a hook.
- Conditions understood:
  - `rsp & 0xf == 0x0`;
  - `[rsp+0x70] == NULL`, `(u16)[rbx] == 0x0`, `(s32)[[rsp+0x40]+0x4] <= 0x0`;
  - `address rbp-0x40 is writable`;
  - `{"sh", rax, r12, NULL} is a valid argv` (including `...`), and `r13 is a valid envp`;
  - any `||` / `&&` combination of these.
- one_gadget is found on PATH or in the usual gem folders (`~/.local/share/gem/ruby/*/bin`, `~/.gem/ruby/*/bin`), since it's often installed as a gem.
- Recent glibc builds (2.40+) often have no gadgets at all; the tab says so. The challenge's own libc usually has some.
- ＋ adds `one_gadget = libc_base + 0x…` to the script.

## Which libc? (**Which libc?** tab)

- Enter leaked addresses of two or more symbols, then **Match local libcs**. It checks:
  - the loaded libc;
  - libcs bundled with the challenge;
  - a folder you name, `$ITTERASSHAI_LIBC_DIR`, or `~/libc-database/{db,libs}`.
- A match is a libc where every leak gives the same page-aligned base. It shows the base, the version, `system` and `/bin/sh`.
- **Search libc.rip ↗** asks [libc.rip](https://libc.rip) online, sending only the symbol names and the low 12 bits of each address. It's only used when you click it.
