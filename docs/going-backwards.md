# Going backwards

There are four ways back, from cheapest to most complete:

| | Costs | Goes back through libc | Re-executes |
|---|---|---|---|
| **Stop history** (Alt+[ / Alt+]) | nothing | yes | no: it only shows earlier stops |
| **Save points** (Alt+S / Alt+R) | a fork | yes | yes: the process is copied, then restored |
| **Record** (GDB's `record full`) | slow stepping while on | not on every glibc build (see below) | yes |
| **rr** | a recording run | yes | yes: a replay of a recorded run |

## Stop history

- The UI keeps the panels from your last 300 stops: registers, disassembly, stack, backtrace, and the frame while Variables is open.
- **Alt+[** goes to an older stop, **Alt+]** to a newer one. Those panels get dashed borders, and the top bar shows "HISTORY · 3 stops back". Esc or the next stop returns to live.
- Nothing is re-executed. Memory, heap and vmmap stay live.

## Save points

Alt+S saves the process at this stop, and Alt+R comes back to it after a crash. See [exploit-loop](exploit-loop.md#save-points).

## Record (GDB)

- Click **Record** in the top bar (or Ctrl+K → `record`). The reverse keys are the forward keys plus Ctrl:

| Key | Action |
|---|---|
| Ctrl+F7 | reverse step |
| Ctrl+F8 | reverse step over |
| Ctrl+⇧F7 | reverse finish |
| Ctrl+F10 | reverse next instruction |
| Ctrl+⇧F10 | reverse step instruction |
| Ctrl+F5 | reverse continue |

- The chip shows REC and the number of instructions in the log, and REPLAY while you're in the past. Stepping forward replays until you're back at the present.

> [!WARNING]
> **On glibc built for x86-64-v3** (CachyOS and some other distros; `pacman -Qi glibc` or your package manager shows the architecture), libc and ld.so use AVX2/BMI2 instructions everywhere. GDB's recorder can't record those ("Process record does not support VEX instruction"), so recording works **inside the binary's own code only**. To keep that usable:
> - stepping over a library call while recording stops the recording, steps over the call, and starts recording again (a toast says the earlier history is gone);
> - Continue stops the recording, because continuing runs libc.
>
> A source-level step over a line that calls libc (debug builds) can still stop with that error inside ld.so. Press Record to stop recording, then Step out (⇧F7) until you're back in your code. **rr has none of these limits.**

## rr

rr records a whole run, then replays it identically, so you can step backwards through anything, libc included. See [rr](rr.md).
