// pwndbg text (annotations, telescope chains, command output) carries ANSI SGR colors.
// We keep pwndbg's *meaning* but use the theme's colors: each basic ANSI color maps to a
// theme token class, so every theme recolors pwndbg's output consistently.

export interface Span { text: string; cls: string }

const FG: Record<number, string> = {
  30: "c-muted", 31: "c-code", 32: "c-string", 33: "c-stack", 34: "c-heap", 35: "c-data", 36: "c-accent", 37: "c-text",
  90: "c-muted", 91: "c-code", 92: "c-string", 93: "c-stack", 94: "c-heap", 95: "c-data", 96: "c-accent", 97: "c-text",
};

// eslint-disable-next-line no-control-regex
const SGR = /\x1b\[([0-9;]*)m/g;
// eslint-disable-next-line no-control-regex
const OTHER = /\x1b\[[0-9;?]*[A-Za-ln-z]|\x1b\][^\x07]*\x07|[\x01\x02]/g;

export function parseAnsi(input: string): Span[] {
  const s = input.replace(OTHER, "");
  const out: Span[] = [];
  let fg = "", bold = false, underline = false, dim = false;
  let last = 0;
  const cls = () => [fg, bold && "b", underline && "u", dim && "dim"].filter(Boolean).join(" ");
  const push = (text: string) => {
    if (!text) return;
    const c = cls();
    const prev = out[out.length - 1];
    if (prev && prev.cls === c) prev.text += text;
    else out.push({ text, cls: c });
  };
  for (const m of s.matchAll(SGR)) {
    push(s.slice(last, m.index));
    last = m.index! + m[0].length;
    const codes = m[1] === "" ? [0] : m[1].split(";").map(Number);
    for (let i = 0; i < codes.length; i++) {
      const c = codes[i];
      if (c === 0) { fg = ""; bold = underline = dim = false; }
      else if (c === 1) bold = true;
      else if (c === 2) dim = true;
      else if (c === 4) underline = true;
      else if (c === 22) { bold = false; dim = false; }
      else if (c === 24) underline = false;
      else if (c === 39) fg = "";
      else if (FG[c]) fg = FG[c];
      else if (c === 38 || c === 48) i += codes[i + 1] === 5 ? 2 : codes[i + 1] === 2 ? 4 : 0; // 256/true color: ignore
    }
  }
  push(s.slice(last));
  return out;
}

export function stripAnsi(s: string): string {
  return s.replace(SGR, "").replace(OTHER, "");
}
