import { describe, expect, it } from "vitest";
import { parseAnsi, stripAnsi } from "./ansi";

describe("parseAnsi", () => {
  it("maps pwndbg colors to theme tokens", () => {
    const s = "\x1b[31m\x1b[1mRAX\x1b[0m, [\x1b[35mstdout@GLIBC_2.2.5\x1b[0m] => \x1b[35m0x7ffff7e51580 (_IO_2_1_stdout_)\x1b[0m ◂— 0xfbad2084";
    expect(parseAnsi(s)).toEqual([
      { text: "RAX", cls: "c-code b" },
      { text: ", [", cls: "" },
      { text: "stdout@GLIBC_2.2.5", cls: "c-data" },
      { text: "] => ", cls: "" },
      { text: "0x7ffff7e51580 (_IO_2_1_stdout_)", cls: "c-data" },
      { text: " ◂— 0xfbad2084", cls: "" },
    ]);
  });

  it("handles stack/heap/underline (rwx) and resets", () => {
    expect(parseAnsi("\x1b[33ma\x1b[34mb\x1b[4mc\x1b[24md\x1b[39me")).toEqual([
      { text: "a", cls: "c-stack" },
      { text: "b", cls: "c-heap" },
      { text: "c", cls: "c-heap u" },
      { text: "d", cls: "c-heap" },
      { text: "e", cls: "" },
    ]);
  });

  it("skips 256-color/truecolor params and non-color escapes", () => {
    expect(parseAnsi("\x1b[38;5;208mx\x1b[0m\x1b[2Ky")).toEqual([{ text: "xy", cls: "" }]);
    expect(parseAnsi("\x1b[38;2;1;2;3;32mz")).toEqual([{ text: "z", cls: "c-string" }]);
  });

  it("plain text stays one span; empty gives none", () => {
    expect(parseAnsi("hello")).toEqual([{ text: "hello", cls: "" }]);
    expect(parseAnsi("")).toEqual([]);
  });

  it("strips", () => {
    expect(stripAnsi("\x1b[31mmain+28\x1b[0m")).toBe("main+28");
  });
});
