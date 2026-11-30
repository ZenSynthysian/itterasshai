# Payload check

**Did the program get what your script sent?** The payload check answers that, with a warning on the line of the send that went wrong (Script window → **payload check**).

## How it works

- Every call to an input function in the binary's own code gets two internal breakpoints that never stop the program: one at the call (its arguments) and one right after it (its result). Covered:
  - input: `gets`, `fgets`, `scanf("%s"/"%Ns")`, `read`, `getline`, `fread`, `getchar`/`getc`/`fgetc`, including glibc's `__isoc23_` and `_chk` names;
  - copies: `strcpy`, `strcat`, `stpcpy`, `sprintf("%s")`, `strdup`.
- The script's sends are recorded as one stream. Each input call's result is worked out with that function's rules and checked against the real buffer.
- The program behaves exactly the same with the check on or off.

## What it tells you

| You see | Means |
|---|---|
| `fgets stopped at 0x0a (newline) at offset 17 of this send` | a newline inside your payload: the program took 18 bytes, and the rest waits for the next read |
| `scanf stopped at 0x20 (space)` | `%s` ends at whitespace (0x09–0x0d, 0x20) |
| `fgets reads at most 31 bytes here (size 32)` | the size limit cut it |
| `strcpy copies only 2 bytes: your payload has 0x00 at offset 2` | the data arrived, but a later copy stops at the null byte |
| `read() is waiting, but 20 bytes you sent are sitting in stdin's stdio buffer` | an earlier `fgets`/`scanf` read ahead (stdin is buffered), so `read()` never sees those bytes. Wait for the prompt before sending, or the program needs `setvbuf(stdin, …, _IONBF)`. Reported at the next stop, e.g. when you press Pause on a hung exploit |

A cut inside binary data (a `p64` with a `0x0a` in it) is a **warning**. In plain text lines it's a **note**, because sending several answers at once is usually deliberate.

## Limits

- Only calls from the binary's own code are seen; a `scanf` called by a library isn't.
- Scanf formats other than a single `%s` only advance the stream if the buffer matches.
- Only sends made by the exploit script are checked, not ones typed in the console or the pane.
