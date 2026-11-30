// Export the exploit script as a standalone pwntools solver (solve.py).
//
// The script window runs pwnio's API inside GDB (sendline, recvuntil, …, bare). pwntools has the
// same calls on a tube, so they become io.sendline(…) etc. GDB-only lines are commented out, and
// bases taken from this GDB run (ASLR off) are flagged: on the real target they must come from a leak.

const TUBE_CALLS = ["sendlineafter", "sendafter", "sendline", "send", "recvuntil", "recvline", "recvall", "recv", "clean", "interactive"];
const CALL = new RegExp(`(?<![\\w.])(${TUBE_CALLS.join("|")})\\s*\\(`, "g");

export interface ExportOpts { binary: string; libc?: string | null; host?: string; port?: number }

export function toPwntools(code: string, o: ExportOpts): string {
  const out: string[] = [];
  let interactive = false;
  const usesLibc = /\blibc_base\b/.test(code);
  for (const raw of code.replace(/\s+$/, "").split("\n")) {
    const line = raw.replace(/\s+$/, "");
    const indent = /^\s*/.exec(line)![0];
    const body = line.slice(indent.length);
    if (/^#/.test(body) && /Exploit script\.|Ctrl\+Enter|Ctrl\+Shift\+Enter|Shift\+Enter|⇧F5 replays/.test(body)) continue; // the template's help
    if (/^gdb\./.test(body) || /\bgdb\.execute\(/.test(body)) {
      out.push(`${indent}# (GDB only) ${body}`);
      continue;
    }
    // A base computed in this GDB run is only right with ASLR off.
    const base = /^(libc_base|exe_base)\s*=\s*(0x[0-9a-f]+)\b(.*)$/i.exec(body);
    if (base) {
      const which = base[1] === "libc_base" ? "libc" : "exe";
      out.push(`${indent}${base[1]} = ${base[2]}  # TODO: from a leak on the real target (this value is from a GDB run, ASLR off)`);
      if (which === "exe") out.push(`${indent}exe.address = exe_base`);
      else out.push(`${indent}libc.address = libc_base`);
      continue;
    }
    const converted = body.replace(CALL, (_m, fn: string) => `io.${fn}(`);
    if (/^io\.interactive\(/.test(converted)) interactive = true;
    out.push(indent + converted);
  }
  const host = o.host || "localhost";
  const port = o.port ?? 1337;
  const header = [
    "#!/usr/bin/env python3",
    "# Exported from Itterasshai's exploit script.",
    "#   python3 solve.py            run locally",
    "#   python3 solve.py GDB        run under GDB (gdb.debug)",
    `#   python3 solve.py REMOTE [HOST=${host} PORT=${port}]`,
    "from pwn import *",
    "",
    `exe = context.binary = ELF(${JSON.stringify(o.binary)}, checksec=False)`,
    usesLibc ? `libc = ELF(${JSON.stringify(o.libc || "/usr/lib/libc.so.6")}, checksec=False)` : null,
    "",
    "",
    "def start():",
    "    if args.REMOTE:",
    `        return remote(args.HOST or ${JSON.stringify(host)}, int(args.PORT or ${port}))`,
    "    if args.GDB:",
    "        return gdb.debug([exe.path], gdbscript=\"continue\")",
    "    return process([exe.path])",
    "",
    "",
    "io = start()",
    "",
  ].filter((l) => l !== null) as string[];
  const tail = interactive ? [] : ["", "io.interactive()"];
  return [...header, ...out, ...tail, ""].join("\n");
}
