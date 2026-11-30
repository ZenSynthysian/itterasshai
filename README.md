# Itterasshai

A GUI for [pwndbg](https://pwndbg.re), made for pwn and CTF work. It runs your real pwndbg inside GDB and shows it in the browser: registers, disassembly, stack, memory and the heap update at every stop. The console is the real GDB/pwndbg prompt, so every command you know still works.

![Stopped in main: registers, disassembly, stack, console, memory](docs/screenshots/chromium/m3-stopped.png)

## Install

Itterasshai runs from a clone of this repository; there's no package to install from PyPI.

You need:
- **pwndbg** (`pwndbg` on PATH);
- **Python 3.12+**;
- **Node.js 20+ and pnpm** (to build the UI once);
- **gcc**.

On Arch: `pacman -S pwndbg nodejs pnpm gcc`.

```sh
git clone <this repo> itterasshai && cd itterasshai
make dev
```

`make dev` does the following:
1. checks the prerequisites;
2. builds the UI;
3. installs the `itterasshai` command as an editable install, so this checkout is what runs (uv, else pipx, else `pip --user`);
4. builds the test programs;
5. runs `itterasshai doctor`.

`doctor` lists what's missing and how to fix it. Run it again any time:

```sh
itterasshai doctor
```

To update, `git pull`, then `make ui` if the UI changed.

Optional extras, each checked by `doctor`:

| Extra | Gives you | Install (Arch; others similar) |
|---|---|---|
| `rr` + `kernel.perf_event_paranoid ≤ 1` | reverse execution through libc | `rr` from the AUR; `sudo sysctl kernel.perf_event_paranoid=1`. AMD Zen CPUs need one more step, see [rr](docs/rr.md#setup) |
| `ROPgadget` | the Gadgets window | `pacman -S ropgadget` |
| `one_gadget` | the one_gadget tab | `gem install one_gadget` (found in the gem folder even when it isn't on PATH) |
| `radare2` + `r2ghidra` | the Decompiler window | `pacman -S radare2`, then `r2pm -ci r2ghidra` (without r2ghidra, r2's simpler pseudo-code) |
| `seccomp-tools` | the BPF listing in the Seccomp window (the table works without it) | `gem install seccomp-tools` |
| `pwntools` for GDB's Python | `%n` payloads in the Format string window; pwntools' `p64`/`flat` in scripts | `pacman -S python-pwntools` |
| `jedi`, `pyflakes` | completion and error underlines in the exploit editor | installed with itterasshai |
| `gcc` | your own C structs (Inspect → Types) | already needed for the test programs |

Everything else works without them: a window whose tool is missing says what to install.

## Use

```sh
itterasshai ./chall                  # opens the browser
itterasshai ./chall arg1 arg2
itterasshai --no-open ./chall        # prints the URL instead
```

It listens on `127.0.0.1:47330`, and the URL carries a per-session token. Keeping the same port means the same browser origin, so your theme, layout and per-binary data come back next time. More in [debugging](docs/debugging.md).

**Ctrl+K** opens the command palette. It finds every window, function, setting and action, and runs GDB commands (`> cmd`), addresses (`@ addr`) and settings (`: …`). **Ctrl+K → `keys`** lists every shortcut.

| Keys | Action |
|---|---|
| F5 / ⇧F5 / F6 | start or continue / restart / pause |
| F7 / ⇧F7 / F8 | step into / step out / step over |
| F10 / ⇧F10 | next instruction / step instruction |
| Ctrl + the same keys | the same, backwards |
| Alt+[ / Alt+] | older / newer stop in the history |
| Alt+arrows (or Alt+H J K L) | move focus between panels |
| Alt+Z | zoom the focused panel |
| Alt+S / Alt+R | save point / go back to it |
| Ctrl+\` · Alt+0 · Alt+M | next window · window manager · minimize |
| Space | Disassembly: listing ⇄ control-flow graph |

Some browsers keep a few of these keys for themselves; [keyboard](docs/keyboard.md) lists them and how to check yours.

**Talking to the program.** Itterasshai comes with **pwnio**, which gives the console pwntools-style I/O over one pty shared with the Program I/O pane and the exploit script: `pio run` (or `pio run -b` to keep the prompt), then `recvuntil`, `sendline`, `interactive` and the rest, or `pi leak = int(recvline(), 16)` to use them from Python. If your own gdbinit already loads a pwnio, Itterasshai uses that copy instead. See [program-io](docs/program-io.md).

## What's in it

| | |
|---|---|
| **Core panels** | registers (changes highlighted), disassembly (the whole function, lines around pc, or a graph), stack telescope, backtrace, memory, vmmap, heap, program I/O, and the real pwndbg console. Docs: [debugging](docs/debugging.md) |
| **Stepping** | step into your own functions, skipping PLT and libc. Every stop goes into a history you can scrub (Alt+[ ]). Reverse execution uses GDB's record, or rr through libc. Docs: [going backwards](docs/going-backwards.md) |
| **Variables** | locals of any frame or function, with live values or the static stack layout (offsets from rbp, distance to the saved rip, overflow hints), and which instructions use each one. Docs: [variables-and-types](docs/variables-and-types.md) |
| **Inspect** | structs and arrays as live trees; your own C structs for stripped binaries |
| **Exploit loop** | a Python editor with completion that drives the program (`sendlineafter`, `u64`, `cyclic`…). It replays on restart and exports to a pwntools script. Also: crash card with cyclic offset, save points. Docs: [exploit-loop](docs/exploit-loop.md) |
| **Payload check** | when the program takes less than your script sent (a newline cut `fgets`, a space cut `scanf`, `strcpy` stopped at `\0`, bytes stuck in stdio's buffer), a warning on the send's line. Docs: [payload-check](docs/payload-check.md) |
| **ROP chain** | the stack read as a chain: gadgets, the values they pop, calls with their arguments, and progress as you step. Docs: [rop-chain](docs/rop-chain.md) |
| **Remote** | run the same script against `host:port` or the binary without a debugger; live output, then type into the connection. Docs: [remote](docs/remote.md) |
| **one_gadget, which libc** | one_gadget with each condition checked against the registers at this stop; the libc from leaked addresses (local libcs, or libc.rip on request). Docs: [libc](docs/libc.md) |
| **Format strings** | which printf calls take your data, `%N$p` of your input, a leak table (canary, libc, PIE) and `%n` write payloads. Docs: [format-strings](docs/format-strings.md) |
| **Seccomp** | the filter the program installs, caught as it's installed: allowed/killed per syscall, argument-dependent rules, ORW and bypass hints. Docs: [seccomp](docs/seccomp.md) |
| **Decompiler** | pseudo-C of the function at pc (r2ghidra), the current line marked, addresses linked to the disassembly. Docs: [decompiler](docs/decompiler.md) |
| **Notes, writeup** | notes per binary, a timeline the session records by itself (crashes with offsets, script runs, …), and a markdown writeup with the solver. Docs: [notes-and-writeup](docs/notes-and-writeup.md) |
| **Recon** | checksec, GOT/PLT, libc offsets and base calculator, ROP gadgets, watch expressions. Docs: [recon](docs/recon.md) |
| **Heap** | heap map: chunks to scale, free lists with safe-linking undone, warnings (misaligned next, double free, broken chain), what changed at each stop, safe-linking calculator. Docs: [heap](docs/heap.md) |
| **Graph** | control-flow graph of a function, live pc block, branch prediction. Docs: [graph](docs/graph.md) |
| **rr** | record once, replay and reverse-step anywhere, libc included. Docs: [rr](docs/rr.md) |
| **Plugins** | one Python file each, hot-reloaded: tables, text, graphs (the linked-list/tree viewer is one). Docs: [plugins](docs/plugins.md) |
| **Windows** | anything opens as a floating window that you can tile, minimize, or switch with the keyboard. Docs: [window-manager](docs/window-manager.md) |
| **Settings** | ⚙ in the top bar: theme, motion, defaults, layout reset, and the data remembered for this binary |

Remembered per binary in your browser:
- the exploit script;
- breakpoints (as `*symbol+offset`, so PIE and ASLR don't matter);
- watch expressions;
- your C types;
- plugin parameters.

<table><tr>
<td><img src="docs/screenshots/chromium/heapmap.png" alt="Heap map with a poisoned tcache pointer"></td>
<td><img src="docs/screenshots/chromium/ex-script.png" alt="Exploit script driving the program"></td>
</tr><tr>
<td><img src="docs/screenshots/chromium/cfg-panel.png" alt="Control-flow graph"></td>
<td><img src="docs/screenshots/chromium/vars-uses.png" alt="Variables with their uses"></td>
</tr></table>

## Troubleshooting

- **Start with `itterasshai doctor`.**
- **F-keys or Alt shortcuts do nothing:** the browser keeps some of them. Ctrl+K → `key check` shows which keys reach the page, and every action is also in Ctrl+K and on the toolbar. See [keyboard](docs/keyboard.md#keys-your-browser-may-keep).
- **"port 47330 is busy":** another session is running. The new one uses a random port and works, but this tab won't see your saved theme and layout.
- **The bridge doesn't connect / `websockets` is missing:** the bridge runs inside GDB's own Python. Modules it lacks are taken from itterasshai's install. If `doctor` still reports them missing, install them for the Python GDB uses (`pip install websockets`).
- **rr won't record:** see [rr setup](docs/rr.md#setup) (`perf_event_paranoid`, the AMD Zen workaround, VMs).
- **one_gadget tab says no gadgets:** recent glibc builds (2.40+) often have none; use a ROP chain to `system("/bin/sh")`. On the challenge's own libc (bundled next to it) there usually are some.
- **Decompiler output is rough or missing:** install r2ghidra (`r2pm -ci r2ghidra`); `doctor` says whether radare2 sees it.
- **Seccomp window says a filter is active but shows none:** it was installed by a raw `syscall` instruction rather than through libc's `prctl`/`syscall`. `/proc` still shows the filter; dump it with `seccomp-tools dump ./chall`.
- **Payload check says nothing:** it only sees calls from the binary's own code to `gets`/`fgets`/`scanf`/`read`/…, and only for sends made by the exploit script.
- **Reverse stepping stops at libc calls without rr:** GDB's `record` can't record some glibc builds (e.g. x86-64-v3), so recording pauses around those calls. rr has no such limit. See [going backwards](docs/going-backwards.md#record-gdb).
- **`recvuntil` returns `b""` right away:** the program is stopped, so there's nothing to wait for; the console says why. Continue with `c` first. See [program-io](docs/program-io.md#when-a-receive-finds-nothing).
- **F5 hangs:** Ctrl+C in the console should get the prompt back. To see where GDB is stuck, see [development](docs/development.md#debugging-a-hang).

## Documentation

| Doc | About |
|---|---|
| [debugging](docs/debugging.md) | starting a session, the panels, F5 on any binary, stepping, disassembly, breakpoints, the palette, settings |
| [keyboard](docs/keyboard.md) | every shortcut, and the keys browsers keep |
| [program-io](docs/program-io.md) | pwnio: sending to and receiving from the program, the Program I/O pane |
| [going-backwards](docs/going-backwards.md) | stop history, save points, GDB's record, rr |
| [variables-and-types](docs/variables-and-types.md) | the Variables window, Inspect, your own C types |
| [exploit-loop](docs/exploit-loop.md) | crash card and cyclic offsets, save points, the exploit script, export to pwntools |
| [payload-check](docs/payload-check.md) | did the program get what your script sent? |
| [rop-chain](docs/rop-chain.md) | the stack read as a ROP chain |
| [remote](docs/remote.md) | running the script against the real target |
| [recon](docs/recon.md) | checksec, GOT, libc offsets and base, gadgets, watch |
| [libc](docs/libc.md) | one_gadget checked live, which libc from leaks |
| [format-strings](docs/format-strings.md) | printf calls, argument slots, `%n` writes |
| [seccomp](docs/seccomp.md) | the filter table and bypass hints |
| [heap](docs/heap.md) | heap map, safe-linking |
| [graph](docs/graph.md) | the control-flow graph |
| [decompiler](docs/decompiler.md) | pseudo-C next to the disassembly |
| [notes-and-writeup](docs/notes-and-writeup.md) | notes, the session timeline, writeups |
| [rr](docs/rr.md) | rr record and replay |
| [plugins](docs/plugins.md) | writing plugins |
| [window-manager](docs/window-manager.md) | floating windows, minimizing, keyboard switching |
| [development](docs/development.md) | building, testing, and how it fits together |

## License

MIT. See [LICENSE](LICENSE).
