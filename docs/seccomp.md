# Seccomp (Ctrl+K → `seccomp`)

A toast appears when the program installs a seccomp filter, and the Seccomp window shows what it allows.

## Catching the filter

- Silent breakpoints on libc's `prctl()` and `syscall()` catch `prctl(PR_SET_SECCOMP, …)` and `seccomp(SECCOMP_SET_MODE_FILTER, …)`. libseccomp's `seccomp_load` uses one of them.
- They're set once per session as pending breakpoints by name, so a filter installed before the first stop (or after an exec) is caught too.
- A filter installed with a raw inline `syscall` instruction isn't seen. The window still says a filter is active (from `/proc/<pid>/status`); dump it with `seccomp-tools dump ./chall`.

## The table

A classic-BPF interpreter runs the filter for every syscall number:

- each verdict: ALLOW, KILL_PROCESS, ERRNO(n), TRAP, and so on;
- **depends on the arguments** when the verdict changes with them (e.g. `mprotect` with PROT_EXEC refused);
- the common syscalls come first, and **all** shows every one.

## Hints

- **ORW:** no `execve`, but open/openat + read + write work.
- **x32 bypass:** the filter doesn't reject numbers ≥ 0x40000000. This only works if the kernel has x32 support.
- **32-bit bypass:** the filter doesn't check the architecture.

If [seccomp-tools](https://github.com/david942j/seccomp-tools) is installed, its BPF disassembly is shown too.
