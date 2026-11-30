import { describe, expect, it } from "vitest";
import { fuzzyScore } from "./fuzzy";

describe("fuzzyScore", () => {
  it("rejects non-subsequences", () => {
    expect(fuzzyScore("xyz", "Memory")).toBe(-1);
  });
  it("prefers prefixes, then word starts", () => {
    const items = ["Vmmap", "Memory", "Heap", "Breakpoints"];
    const rank = (q: string) => [...items].sort((a, b) => fuzzyScore(q, b) - fuzzyScore(q, a))[0];
    expect(rank("mem")).toBe("Memory");
    expect(rank("hp")).toBe("Heap");
    expect(rank("bp")).toBe("Breakpoints");
  });
  it("empty query matches everything equally", () => {
    expect(fuzzyScore("", "anything")).toBe(0);
  });
});
