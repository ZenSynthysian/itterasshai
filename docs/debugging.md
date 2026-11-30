# Debugging basics

## Starting a session

```sh
cd path/to/challenge                 # run from the challenge's folder, so flag.txt etc. resolve as the binary expects
itterasshai ./chall                  # opens your default browser
itterasshai ./chall arg1 arg2        # program arguments go after the binary
itterasshai --no-open ./chall        # print the URL instead of opening a browser
```

| Option | Does |
|---|---|
| `--port N` | launcher port. The default is 47330, or a random port if that one is busy; `0` always picks a random one |
| `--no-open` | don't open a browser; print the URL |
| `--gdb CMD` | the debugger command (default `pwndbg`). Use `--gdb gdb` if your own gdbinit loads pwndbg |
| `-x FILE` | an extra GDB script to source (repeatable) |
| `--ui-dev URL` | use a Vite dev server instead of the built UI (development) |

- **The port stays fixed on purpose.** The browser keys saved data by origin, so the same port brings back your theme, panel sizes, windows and per-binary data. A second session at the same time falls back to a random port, starts with defaults, and says so.
- **The URL carries a token.** Every connection needs it. A bookmark or an old link from your history shows an explanation page instead of hanging.
- **Quitting:** type `quit` in the console, or press Ctrl+C in the launcher's terminal.

## The screen

Six panels are docked: **Registers**, **Disassembly**, **Stack**, **Backtrace**, **Console | Program I/O**, and **Memory | Heap | Vmmap**. Everything else opens as a floating window from **Ctrl+K** (see [window-manager](window-manager.md)).

- Drag the gutters between panels to resize them; sizes are remembered.
- **Alt+Z** (or double-click a panel's header) zooms the focused panel to fill the dock, and it fetches more data while zoomed: about 80 disassembly lines, 96 stack slots, 64 memory rows. Esc or Alt+Z restores it.
- While the program runs, or after it exits, the panels dim their last-stop data instead of going blank.
- Changed registers, stack slots and memory **flash** at each stop. If you step faster than about 4 times a second, effects switch off ("rapid-step" in the status bar) and come back when you slow down. **⚙ Settings → Motion** is on, off, or "follow system" (the default, which respects `prefers-reduced-motion`).
- The status bar shows the bridge state, the time each stop took, and the binary's protections (see [recon](recon.md)).

## Starting the program (F5)

F5 picks a plan from the ELF headers, so it stops somewhere useful on every kind of binary. In every case the program runs on pwnio's pty, so [Program I/O](program-io.md) and the exploit script work.

| Binary | Stops at |
|---|---|
| has `main`, dynamic | `main` |
| has `main`, static | `main` |
| stripped, dynamic (PIE too) | the real `main`: it stops in `__libc_start_main`, then hops to the address in `rdi` (a toast shows it) |
| static, no `main`, not PIE | the entry point |
| static PIE, stripped | it can't stop early: it runs, and a toast says so. Press F6 to pause |

The hop to `main` reads `rdi`, so it assumes x86-64; on other architectures F5 stops in `__libc_start_main`.

## Stepping

| Toolbar | Key | Does |
|---|---|---|
| Continue | F5 | start or continue |
| Restart | ⇧F5 | restart (and replay the exploit script, see [exploit-loop](exploit-loop.md)) |
| Pause | F6 | interrupt a running program |
| Step into | F7 | step a source line or instruction, **entering this binary's own functions** |
| Step out | ⇧F7 | finish the current function |
| Step over | F8 | step over calls |
| Over ins | F10 | next instruction, over calls |
| | ⇧F10 | step one instruction, into anything |

**Step into (F7) skips library plumbing.** Calls to `@plt` stubs and library functions are stepped over, so F7 on `call setvbuf@plt` doesn't walk you through the dynamic linker's resolver. The first time, a toast says so. **⇧F10 still steps into anything.** When pc is on a `call`, its row shows what F7 will do: "F7 step into", or "library · F7/F8 step over · ⇧F10 into".

On a **static** binary, libc is part of the binary, so F7 treats its functions as yours and enters them. Use F8 to step over `printf` and friends.

The toolbar types the command into the console (`nexti`, `step`, …), exactly as if you had typed it, so GDB's history and prompt stay normal.

## Disassembly

- **fn view (the default)** shows the whole function that contains pc and follows pc through it. Rows show `+offset` rather than repeating `<func+12>`, which leaves room for pwndbg's annotations.
- **near view** shows N lines around pc. Change N with `−` / `+` in the header, or Ctrl+K → `: disasm lines 40` (5–400). The view and the line count are remembered.
- **Stripped code** has no function bounds, so the panel uses the near view and says "near (no symbol)".
- **Navigate by clicking.** Click any code address (a `call` target, a return address on the stack, a backtrace frame) to show that function; the header reads "viewing pwnme · Esc back to pc". Esc walks back one step at a time. Shift-click opens the function in its own window; Alt-click opens a telescope.
- **Functions:** type a function's name in Ctrl+K. Your functions come first, `@plt` stubs are tagged, and C runtime functions are pushed down. ↵ shows it in the panel, ⇧↵ opens a window, Ctrl↵ runs `disassemble` in the console. Ctrl+K → `functions` opens a window with every function and PLT stub, a filter, and a ● breakpoint button. It works before the program starts.
- **Space** switches the panel between the listing and the [control-flow graph](graph.md).

## Breakpoints

- Click the gutter left of an instruction to add or remove one. Ctrl+K → `b vuln` adds one by name; Ctrl+K → `breakpoints` opens the list, where you can toggle, add and remove them.
- Breakpoints typed in the console show up everywhere too.
- **A breakpoint in the middle of an instruction is refused** by the gutter, the palette and the Functions window, with the right address in the message. GDB would write its int3 into the instruction, and the program would die with SIGILL. Breakpoints typed in the console are left to GDB.
- **Breakpoints are remembered per binary**, as `*symbol+offset` (`*0x401196` becomes `*vuln+20`), so PIE, ASLR and a different libc build don't break them. Disabled state and conditions are kept, and names in libraries that aren't loaded yet become pending breakpoints. They come back once per GDB session, before the UI counts as connected, so F5 right away stops at them. If GDB already has breakpoints (from your gdbinit, say), nothing is added.

## Registers, stack and memory

- Pointers are clickable everywhere: a click shows the address in the Memory tab, Shift-click opens a Memory window, and Alt-click opens a Telescope window. Hover shows the region and symbol.
- **Memory** shows qword rows with ASCII, and marks saved rbp and rip. Its address field takes any expression, including bare registers (`rsp+0x40`). Double-click a row, type 8 hex bytes and press Enter to write memory; every panel refreshes.
- **Vmmap** lists the mappings. **Heap** shows the bins and chunks; see [heap](heap.md).

## The command palette (Ctrl+K)

It finds every window, function, action and setting by fuzzy search.

| Prefix | Does |
|---|---|
| `> cmd` | runs a GDB/pwndbg command in the console (⇧↵ pins it as a window that re-runs at every stop, see [plugins](plugins.md#pinned-commands-no-code)) |
| `@ expr` | resolves an address live and shows it in Memory (⇧↵: a Memory window) |
| `: setting` | settings: `: theme sakura`, `: context on`, `: disasm lines 40`, … |
| `mem rsp+0x40` | opens a Memory window there |
| `b name` | adds a breakpoint |

↵ opens the result (a window for windows), ⇧↵ docks or opens it differently as noted, Ctrl↵ runs the equivalent console command, and Tab completes.

## The console

The console is the real GDB/pwndbg prompt: completion, history, `pi`, and every command you know. pwndbg's context is hidden there by default, because the panels show it. `itt context on` brings it back.

| Command | Does |
|---|---|
| `itt status` | the bridge URL and clients, the last stop, per-slice timings, and which pwnio is loaded |
| `itt context on\|off` | show or hide pwndbg's context in the console |
| `itt plugins` | list plugins and their errors |
| `itt reload` | reload every plugin |

## Settings (⚙ in the top bar)

- **Appearance:** theme (Dusk, Sakura, Lavender Ink, Midnight Ink) and motion (animations, flashes, smooth scrolling).
- **Disassembly:** default view and lines around pc.
- **Heap & exploit:** chunk header or user pointer addresses, and whether ⇧F5 replays the exploit script.
- **Layout:** reset panel sizes and open windows.
- **Remembered for this binary:** the exploit script, breakpoints, watch expressions and your C types, each with a **forget** button.

Everything is stored in your browser, keyed by the binary GDB was started with.
