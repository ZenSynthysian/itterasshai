# Program I/O and pwnio

Itterasshai comes with **pwnio**, which gives the GDB console pwntools-style I/O with the program being debugged. The program's stdin, stdout and stderr go through one pty, and three things share it:

- the console's pwnio commands (`recvuntil`, `sendline`, …);
- the **Program I/O** pane next to the console;
- the [exploit script](exploit-loop.md#exploit-script).

What one of them reads is gone for the others, as with a real pipe, but the pane always shows a copy of everything in both directions.

## Running the program on pwnio's pty

F5 does this for you (see [debugging](debugging.md#starting-the-program-f5)). By hand:

| Command | Does |
|---|---|
| `pio run [ARGS...]` | run the program with its stdin/stdout/stderr on pio's pty |
| `pio run -b [ARGS...]` | the same, in the background: the prompt stays usable while the program runs |
| `pio status` | the pty, the program's state, and the buffers (output not taken yet, input queued, bytes sent) |
| `pio close` | close the pty |

`pio run` needs `set startup-with-shell on` (GDB's default), because it uses shell redirection.

## Sending and receiving

In the console, each argument is a **Python expression**, evaluated in the same namespace as `pi`:

```
pwndbg> recvuntil b"name? "
pwndbg> sendline b"A"*40 + p64(0x401196)
pwndbg> pi leak = int(recvline(), 16)
pwndbg> sendlineafter b"> ", b"2"
pwndbg> interactive
```

| Command / function | Does |
|---|---|
| `send EXPR` | send bytes to stdin |
| `sendline [EXPR]` | send bytes and a newline |
| `sendafter DELIM, DATA` | wait for `DELIM` in the output, then send `DATA` |
| `sendlineafter DELIM, DATA` | the same, plus a newline |
| `recv [N]` | take up to N bytes of output (default 4096); waits while there's none |
| `recvline` | take one line |
| `recvuntil EXPR` | take output up to and including `EXPR` (a list of delimiters works too) |
| `clean` | discard the output in the buffer and show it |
| `interactive` | connect your terminal to the program. Ctrl+D goes back to pwndbg (the program keeps running); Ctrl+C stops it |

- What a receive returns is printed (`<< 18 bytes b"What's your name? "`) and stored in the variable `last`.
- The same functions exist in Python, from `pi`, `ipi` and the exploit script: `recvuntil(b"> ", drop=True)`, `recvline(keepends=False)`, `recv(8, timeout=1)`.
- Strings are sent as latin-1 bytes; ints are sent as their decimal text.
- Packing helpers are added to the namespace: `p8`–`p64`, `u8`–`u64`, `flat`, `cyclic` and `cyclic_find` from pwntools when GDB's Python has it. Without pwntools you still get `p8`–`p64` and `u8`–`u64`.

### When a receive finds nothing

A receive waits up to `pio-timeout` (2000 ms by default) while the program runs. If the program is **stopped** (a breakpoint, Ctrl+C), waiting can't help, so it returns `b""` at once and says why:

- "the program is stopped, continue with `c`";
- "the program is waiting for GDB to handle an event (signal/library), run this command again";
- "the program is no longer running".

The bytes it did get stay in the buffer for the next receive.

If you send more than the program has read yet, pwnio says how many bytes are waiting; they're delivered as the program reads.

## Settings

| Setting | Default | Does |
|---|---|---|
| `set pio-timeout MS` | 2000 | how long receives wait |
| `set pio-show-output on\|off` | on | print new program output in the console at each prompt |

With `pio-show-output` on, program output shows in the console **and** in the Program I/O pane. Turn it off to keep it in the pane only. The console copy appears at the next prompt, so a background program's last output can show up there late.

## The Program I/O pane

- It shows both directions as they happen: the program's output, and what you sent in dim cyan.
- Click in it and type to send. Enter sends a newline, like `sendline`.
- A reloaded or reconnecting page gets the last 1 MB back.

## Your own pwnio

If your gdbinit already loads a pwnio (any file that defines pwnio's `Tube` in GDB's Python), Itterasshai uses that one and doesn't load its bundled copy on top. `itt status` and `itterasshai doctor` say which one is in use.
