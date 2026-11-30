import { describe, expect, it } from "vitest";
import { toPwntools } from "./export";

describe("toPwntools", () => {
  const code = `# Exploit script. pwnio's API runs here: sendline, recvuntil
# my note
recvuntil(b"> ")
offset = 40  # saved rip
payload = b"A"*offset + p64(0x4011a6)
sendline(payload)
gdb.execute('continue')
libc_base = 0x7ffff7c00000  # this run only
system = libc_base + 0x5e930
if True:
    out = recvline()
`;
  const py = toPwntools(code, { binary: "/ctf/chall", host: "chall.ctf", port: 31337 });

  it("turns pio calls into tube calls and keeps the user's code", () => {
    expect(py).toContain('io.recvuntil(b"> ")');
    expect(py).toContain("io.sendline(payload)");
    expect(py).toContain("    out = io.recvline()"); // indentation kept
    expect(py).toContain('payload = b"A"*offset + p64(0x4011a6)');
    expect(py).toContain("# my note");
    expect(py).not.toContain("Exploit script."); // the template's help is dropped
  });
  it("comments GDB-only lines and flags bases from a GDB run", () => {
    expect(py).toContain("# (GDB only) gdb.execute('continue')");
    expect(py).toMatch(/libc_base = 0x7ffff7c00000 {2}# TODO: from a leak/);
    expect(py).toContain("libc.address = libc_base");
    expect(py).toContain("libc = ELF(");
  });
  it("is a runnable solver skeleton", () => {
    expect(py.startsWith("#!/usr/bin/env python3\n")).toBe(true);
    expect(py).toContain('exe = context.binary = ELF("/ctf/chall", checksec=False)');
    expect(py).toContain('remote(args.HOST or "chall.ctf", int(args.PORT or 31337))');
    expect(py.trimEnd().endsWith("io.interactive()")).toBe(true);
  });
});
