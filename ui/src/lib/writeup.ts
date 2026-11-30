// The writeup: binary and protections, your notes, the session's timeline, and the solver.

import { app } from "../state/app";
import { bridge } from "./conn";
import { xp } from "./exploit";
import { toPwntools } from "./export";
import { notes } from "./notes";

interface Checksec { arch: string; bits: number; relro: string; canary: boolean; nx: boolean; pie: boolean; static: boolean; stripped: boolean }

export async function buildWriteup(): Promise<{ markdown: string; path: string }> {
  const hello = app.get().hello;
  const binary = hello?.target ?? hello?.file ?? "binary";
  const name = binary.split("/").pop() ?? binary;
  const [cs, info, sc] = await Promise.all([
    bridge.call<Checksec>("bin.checksec").catch(() => null),
    bridge.call<{ binary: string; path: string; libc: string | null }>("script.export_info").catch(() => null),
    bridge.call<{ caught: { default: string; hints: string[]; exceptions: { name: string; verdict: string; depends: boolean }[] }[] }>("seccomp.status", { disasm: false }).catch(() => null),
  ]);
  const n = notes.get();
  const lines: string[] = [];
  lines.push(`# ${name}`, "", `*${new Date().toISOString().slice(0, 10)}*`, "");
  lines.push("## The binary", "");
  if (cs) {
    lines.push(`- ${cs.arch} (${cs.bits}-bit)${cs.static ? ", static" : ""}${cs.stripped ? ", stripped" : ""}`);
    lines.push(`- NX ${cs.nx ? "on" : "off"} · PIE ${cs.pie ? "on" : "off"} · canary ${cs.canary ? "on" : "off"} · RELRO ${cs.relro}`);
  }
  if (info?.libc) lines.push(`- libc: \`${info.libc.split("/").pop()}\``);
  const f = sc?.caught?.[0];
  if (f) {
    lines.push(`- seccomp: default ${f.default}; ${f.exceptions.slice(0, 8).map((e) => `${e.name} ${e.depends ? "(depends on args)" : e.verdict}`).join(", ")}`);
    for (const h of f.hints) lines.push(`  - ${h}`);
  }
  lines.push("");
  if (n.text.trim()) lines.push("## Notes", "", n.text.trim(), "");
  if (n.events.length) {
    lines.push("## How it went", "");
    for (const e of n.events) lines.push(`- ${new Date(e.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} **${e.kind}**: ${e.text}`);
    lines.push("");
  }
  const code = xp.get().code;
  if (code.trim()) {
    lines.push("## Solver", "", "```python", toPwntools(code, { binary: info?.binary ?? binary, libc: info?.libc ?? null }).trimEnd(), "```", "");
  }
  const dir = info?.path ? info.path.replace(/\/[^/]*$/, "") : ".";
  return { markdown: lines.join("\n"), path: `${dir}/writeup.md` };
}
