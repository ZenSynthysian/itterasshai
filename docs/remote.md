# Run against a remote target

Script window → **Remote ▸** runs the same exploit script outside the debugger:

| Target | Is |
|---|---|
| **host:port** | the real service |
| **this binary, no debugger** | the binary started on its own in a pty, with real ASLR, no GDB, and none of Itterasshai's `ITTERASSHAI_*` variables in its environment. The closest thing to the server you can run locally |

- **What the script has:** the same functions as pwnio (`send`, `sendline`, `recv`, `recvuntil`, `recvline`, `sendafter`, `sendlineafter`, `clean`), the packing helpers (`p64`/`u64`/`flat`, from pwntools when installed) and `cyclic`.
- **Output:** progress marks the editor gutter like a local run. The target's output streams into the panel: non-printable bytes as `\xNN`, your input in the accent colour, `print()` in green.
- **Afterwards:** the connection stays open (and `interactive()` ends the script there), so the input line types into it. With a shell, type `cat flag`. **■ Stop** closes it.
- **gdb lines:** a line that uses `gdb` or `pwndbg` stops the run with "there's no debugger on the real target".

Bases you took from the GDB run (where ASLR is off) won't hold on a real target; compute them from a leak. [Export .py](exploit-loop.md#export-as-a-pwntools-solver) marks those lines for you.
