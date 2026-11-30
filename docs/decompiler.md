# Decompiler (Ctrl+K → `decompiler`)

- **Output:** pseudo-C of the function at pc, or one you name, from radare2's [r2ghidra](https://github.com/radareorg/r2ghidra). Without r2ghidra it falls back to r2's simpler `pdc` output. Install r2ghidra with `r2pm -ci r2ghidra`; `itterasshai doctor` says whether radare2 sees it.
- **Addresses:** each line shows its address (on the first line it belongs to) and links to the Disassembly.
- **Current line:** the line pc is in is highlighted. pc is usually on the instructions that prepare a statement, while r2ghidra anchors each line on the operation itself (the call, the store), so the current line is the one owning the first address at or after pc.
- **Libraries and PIE:** functions in libraries work too. PIE binaries and libraries are loaded at their real base, so addresses match the process.
- **Speed:** about 0.3 s per function, then cached.
