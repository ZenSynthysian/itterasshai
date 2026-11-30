# Development

## Setup

```sh
git clone <this repo> itterasshai && cd itterasshai
make dev          # prerequisites, UI build, editable install, test programs, doctor
```

The `itterasshai` command is an editable install, so it always runs this checkout.

| Command | Does |
|---|---|
| `make ui` | build the UI into `ui/dist` (the launcher serves it) |
| `make ui-dev` | prints the two commands for the Vite dev server with hot reload |
| `make run BIN=tests/fixtures/heapfun` | build and debug a test program |
| `make test` | Python unit + integration tests |
| `make test-ui` | TypeScript check + vitest |
| `make e2e` | browser tests on Chromium and Firefox |
| `make check` | all of the above |
| `make tokens` | regenerate the theme tokens from `design/tokens.json` |

## Tests

| Suite | Where | Needs |
|---|---|---|
| unit | `tests/unit`, `ui/src/**/*.test.ts` | Python, pnpm |
| integration | `tests/integration` | pwndbg; each test drives a real pwndbg on a pty, plus websocket clients that act like the UI |
| browser | `tests/e2e` | Playwright for Python (`pip install playwright`), a system Chromium, and Playwright's Firefox (`playwright install firefox`; skipped if missing). `ITT_BROWSER=chromium\|firefox` picks the engine |

- `tests/fixtures/` holds small C programs; `make fixtures` builds them.
- Some tests also use public CTF binaries from `~/Documents/ctf` (for example ROP Emporium's `ret2win` at `~/Documents/ctf/ropemporium/ret2win/ret2win`). They skip themselves when the file isn't there.
- The rr tests skip themselves when rr can't record on the machine (see [rr](rr.md#setup)), with the reason.
- Tests never touch your real plugin folder: they use a temporary one (`ITTERASSHAI_USER_PLUGINS`).
- The browser tests save screenshots to `docs/screenshots/{chromium,firefox}/` and timing data to `tests/e2e/artifacts/`. Only the screenshots the docs use are tracked by git (see `.gitignore`); add a new one there when a doc starts using it.

## How it fits together

```
itterasshai ./chall
  launcher (itterasshai/launcher)       starts pwndbg on a pty as its controlling terminal,
                                        serves the UI and the console's pty over websockets
    pwndbg -q -x itterasshai/bridge/boot.py ./chall
      bridge (itterasshai/bridge)       runs inside GDB's Python: JSON-RPC over websockets,
                                        slices pushed at every stop, features in core_plugins/
  browser (ui/)                         React + Vite; the console is xterm.js on GDB's own pty
```

- **The console is GDB's real pty.** The toolbar and F-keys type commands into it, so GDB's prompt, history and readline behave exactly as if you typed them.
- **`bridge/api.py` is the only module that touches pwndbg internals.** When pwndbg changes, fix it there. Plugins use it through `itterasshai.plugin.api`.
- **Program I/O goes through pwnio** (`itterasshai/pwnio.py`, or the user's own copy, see [program-io](program-io.md)). `core_plugins/io.py` wraps two `Tube` methods in memory to copy both directions to the UI, without changing pwnio.
- **Threads inside GDB block SIGCHLD and SIGINT** (`bridge/threads.py` patches `threading.Thread.start`). Otherwise the kernel can deliver SIGCHLD to a Python thread, and GDB misses that the program stopped until something else wakes it. Suspect this first for any "GDB stuck until poked" bug.
- **The exploit script runs on a worker thread** (`bridge/scriptthread.py`). pwnio calls are handed to GDB's thread one short slice at a time, so breakpoints hit mid-script are handled normally. Internal breakpoints (payload check, seccomp) are hidden from breakpoint lists and removed on exit and exec.
- **Work per stop stays cheap.** Slices that only some windows need (heap, frame, …) are computed only while a client asks for them, tracked per client and dropped on disconnect.
- **The session token never enters an environment.** The launcher passes it to the bridge in a 0600 file that's deleted at boot, and every `ITTERASSHAI_*` variable is removed before the debugged program starts.
- **GDB's Python may lack modules** the bridge needs (websockets, jedi, pyflakes). The launcher offers its own site-packages through `ITTERASSHAI_SITE`, appended after GDB's own paths, so GDB's packages always win.

## Debugging a hang

Start with `ITTERASSHAI_DEBUG_DUMP=1 itterasshai ./chall`, then `kill -USR1 <gdb pid>` prints every Python thread's stack in the console. The test helpers do this automatically when a stop never arrives.
