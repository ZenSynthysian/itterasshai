# rr: record a run, replay it backwards

[rr](https://rr-project.org) records a whole run of the program, then replays it identically, so you can step backwards through anything, libc included. It suits "run with this payload, then investigate the crash backwards": during a replay the program's input is the recorded one.

## Setup

| Needed | How |
|---|---|
| rr | your package manager (on Arch it's in the AUR) |
| `kernel.perf_event_paranoid ≤ 1` | `sudo sysctl kernel.perf_event_paranoid=1` lasts until reboot; a file in `/etc/sysctl.d/` makes it permanent. It loosens a kernel hardening setting for performance counters |
| **AMD Zen CPUs:** the SpecLockMap workaround | rr refuses to record without it ("On Zen CPUs, rr will not work reliably…"). See [rr's Zen page](https://github.com/rr-debugger/rr/wiki/Zen); some distros package it as a `zen_workaround` service. It lasts until reboot unless enabled at boot |
| a real CPU with performance counters | in a VM, the hypervisor must expose them (virtual PMU) |

`itterasshai doctor` checks rr and `perf_event_paranoid`. If something is missing, the rr window says which, with the command to fix it.

## Use

Open Ctrl+K → `rr`:

1. **Record**
   - **Record with the script** runs the program under `rr record`, driven by your [exploit script](exploit-loop.md#exploit-script). Lines are marked ✓/✗ as usual.
   - **Record (interactive)** records a run you drive yourself in the Program I/O pane; press **Stop recording** when done.
   - Program arguments go in the box. The top-bar chip shows `RR ● REC`, then `RR trace ▸ Replay`.
2. **Replay latest** (or any earlier trace) starts rr's debug server and connects this pwndbg session to it. The chip shows `RR ⏪ REPLAY`.
3. While replaying, every panel works, and:

   | Key | Action |
   |---|---|
   | F5, F7, F8, F10 | go forward |
   | Ctrl + F5, F7, F8, F10, ⇧F7, ⇧F10 | go backwards, into and through libc |
   | ⇧F5 | back to the start of the recording |
   | breakpoints, watch expressions | work in both directions |

   The replayed output appears in Program I/O.
4. **End replay** disconnects. F5 then runs the program normally again.

Traces are kept for the session in a temporary folder and deleted when GDB exits.

## Reverse stepping over library calls is fast

Against rr's server, GDB's own `reverse-finish` and `reverse-nexti` across a libc call can take most of a minute. In a replay, Itterasshai instead finds the exact `call` instruction (the call just before pc for reverse step over; the caller's call for reverse finish), sets a temporary breakpoint there and reverse-continues, which takes under a second. A source-level reverse step over a line that calls libc (debug builds only) still uses GDB's own command and can be slow.
