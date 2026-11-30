// The exploit-script editor: CodeMirror 6 with Python, and completions / signatures / hover docs /
// lint from the live GDB session (bridge: script.complete, script.signature, script.inspect,
// script.lint, which use jedi and pyflakes on the namespace the script runs in).

import { useEffect, useRef } from "react";
import {
  acceptCompletion, autocompletion, completionStatus, closeBrackets, closeBracketsKeymap, completionKeymap, snippet, snippetCompletion,
  type Completion, type CompletionContext, type CompletionResult,
} from "@codemirror/autocomplete";
import { defaultKeymap, history, historyKeymap, indentMore, toggleComment } from "@codemirror/commands";
import { python } from "@codemirror/lang-python";
import { bracketMatching, HighlightStyle, indentOnInput, indentUnit, syntaxHighlighting } from "@codemirror/language";
import { forceLinting, linter, lintGutter, type Diagnostic } from "@codemirror/lint";
import { highlightSelectionMatches, searchKeymap } from "@codemirror/search";
import { EditorState, Prec, RangeSet, StateEffect, StateField } from "@codemirror/state";
import {
  Decoration, drawSelection, EditorView, gutter, GutterMarker, highlightActiveLine, highlightActiveLineGutter, hoverTooltip,
  keymap, lineNumbers, showTooltip, tooltips, type DecorationSet, type Tooltip,
} from "@codemirror/view";
import { tags as t } from "@lezer/highlight";
import { bridge } from "../lib/conn";
import { setCode, xp, type LineState } from "../lib/exploit";
import { SNIPPETS } from "../lib/snippets";
import { useStore } from "../lib/store";

export interface EditorApi { view: EditorView | null; insertSnippet: (template: string) => void; cursorLines: () => [number, number] }

const pos = (state: EditorState, p: number) => { const l = state.doc.lineAt(p); return { line: l.number, col: p - l.from }; };

// ---------------------------------------------------------------- look

const style = HighlightStyle.define([
  { tag: [t.keyword, t.controlKeyword, t.definitionKeyword, t.operatorKeyword, t.moduleKeyword], color: "var(--accent-text)", fontWeight: "600" },
  { tag: [t.string, t.special(t.string)], color: "var(--mem-string)" },
  { tag: [t.number, t.bool, t.null], color: "var(--mem-data)" },
  { tag: [t.comment, t.lineComment], color: "var(--text-muted)", fontStyle: "italic" },
  { tag: [t.function(t.variableName), t.function(t.propertyName)], color: "var(--mem-code)" },
  { tag: [t.definition(t.variableName), t.definition(t.function(t.variableName))], color: "var(--mem-stack)" },
  { tag: [t.className, t.typeName], color: "var(--mem-heap)" },
  { tag: [t.operator, t.punctuation, t.bracket], color: "var(--text-muted)" },
  { tag: t.propertyName, color: "var(--text-primary)" },
]);

const theme = EditorView.theme({
  "&": { height: "100%", backgroundColor: "var(--bg-panel)", color: "var(--text-primary)", fontSize: "12px" },
  "&.cm-focused": { outline: "none" },
  ".cm-scroller": { fontFamily: "var(--font-mono)", lineHeight: "18px" },
  ".cm-content": { caretColor: "var(--accent-vivid)", padding: "6px 0" },
  ".cm-cursor": { borderLeftColor: "var(--accent-vivid)", borderLeftWidth: "2px" },
  ".cm-gutters": { backgroundColor: "var(--bg-raised)", color: "var(--text-muted)", border: "none", borderRight: "1px solid var(--border-default)" },
  ".cm-activeLine": { backgroundColor: "color-mix(in srgb, var(--accent-vivid) 7%, transparent)" },
  ".cm-activeLineGutter": { backgroundColor: "color-mix(in srgb, var(--accent-vivid) 12%, transparent)", color: "var(--text-primary)" },
  "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, ::selection": { backgroundColor: "color-mix(in srgb, var(--accent-vivid) 28%, transparent) !important" },
  ".cm-matchingBracket": { backgroundColor: "color-mix(in srgb, var(--accent-vivid) 22%, transparent)", outline: "none" },
  ".cm-selectionMatch": { backgroundColor: "color-mix(in srgb, var(--accent-vivid) 12%, transparent)" },
  ".cm-tooltip": { backgroundColor: "var(--bg-raised)", color: "var(--text-primary)", border: "1px solid var(--border-strong)", borderRadius: "6px",
    boxShadow: "0 8px 24px rgb(0 0 0 / .3)", fontFamily: "var(--font-mono)", fontSize: "11.5px" },
  ".cm-tooltip-autocomplete > ul > li": { padding: "2px 8px" },
  ".cm-tooltip-autocomplete > ul > li[aria-selected]": { backgroundColor: "var(--accent-soft)", color: "var(--accent-text)" },
  ".cm-completionDetail": { color: "var(--text-muted)", fontStyle: "normal", marginLeft: "10px" },
  ".cm-completionInfo": { maxWidth: "420px", whiteSpace: "pre-wrap", padding: "6px 9px" },
  ".cm-status-gutter": { width: "12px" },
  ".cm-line-error": { backgroundColor: "color-mix(in srgb, var(--state-danger) 13%, transparent)" },
  ".cm-diagnostic": { fontFamily: "var(--font-mono)" },
  ".cm-sig": { padding: "4px 8px", maxWidth: "520px" },
  ".cm-sig b": { color: "var(--accent-text)" },
  ".cm-sig .doc": { color: "var(--text-muted)", marginTop: "3px", whiteSpace: "pre-wrap" },
  ".cm-hover": { padding: "6px 9px", maxWidth: "520px", whiteSpace: "pre-wrap" },
});

// ---------------------------------------------------------------- run status (✓ / ✗ / running) per statement

class Dot extends GutterMarker {
  constructor(readonly status: string) { super(); }
  eq(o: Dot) { return o.status === this.status; }
  toDOM() { const d = document.createElement("span"); d.className = `st-dot st-${this.status}`; return d; }
}
const setStatus = StateEffect.define<Record<number, LineState>>();
const statusField = StateField.define<{ markers: RangeSet<GutterMarker>; deco: DecorationSet }>({
  create: () => ({ markers: RangeSet.empty, deco: Decoration.none }),
  update(v, tr) {
    for (const e of tr.effects) if (e.is(setStatus)) {
      const doc = tr.state.doc;
      const marks: { from: number; m: GutterMarker }[] = [];
      const decos: { from: number }[] = [];
      for (const [lo, st] of Object.entries(e.value)) {
        for (let l = Number(lo); l <= st.end && l <= doc.lines; l++) {
          const from = doc.line(l).from;
          marks.push({ from, m: new Dot(st.status) });
          if (st.status === "error") decos.push({ from });
        }
      }
      marks.sort((a, b) => a.from - b.from);
      decos.sort((a, b) => a.from - b.from);
      return {
        markers: RangeSet.of(marks.map((x) => x.m.range(x.from))),
        deco: Decoration.set(decos.map((x) => Decoration.line({ class: "cm-line-error" }).range(x.from))),
      };
    }
    return tr.docChanged ? { markers: v.markers.map(tr.changes), deco: v.deco.map(tr.changes) } : v;
  },
  provide: (f) => EditorView.decorations.from(f, (v) => v.deco),
});
const statusGutter = gutter({ class: "cm-status-gutter", markers: (v) => v.state.field(statusField).markers });

// ---------------------------------------------------------------- completions (live namespace + snippets)

async function liveComplete(ctx: CompletionContext): Promise<CompletionResult | null> {
  const word = ctx.matchBefore(/[\w.]*/);
  if (!word || (word.from === word.to && !ctx.explicit)) return null;
  const { line, col } = pos(ctx.state, ctx.pos);
  const r = await bridge.call<{ items: { label: string; type: string; detail?: string; doc?: string }[]; prefix_len: number }>(
    "script.complete", { code: ctx.state.doc.toString(), line, col }, 4000).catch(() => null);
  if (!r || ctx.aborted || !r.items.length) return null;
  return {
    from: ctx.pos - r.prefix_len,
    options: r.items.map((i, k): Completion => ({
      label: i.label, type: i.type, detail: i.detail?.replace(/^[\w.]+/, "") || undefined, boost: -k / 1000,
      info: i.doc || i.detail ? () => { const d = document.createElement("div"); d.textContent = [i.detail, i.doc].filter(Boolean).join("\n\n"); return d; } : undefined,
    })),
    validFor: /^\w*$/,
  };
}

const snippetOptions = SNIPPETS.map((s) => snippetCompletion(s.template, {
  label: s.label, detail: s.title, type: "text", boost: 5,
  info: () => { const d = document.createElement("div"); d.textContent = s.template.replace(/\$\{([^}]*)\}/g, "$1"); return d; },
}));

function snippetComplete(ctx: CompletionContext): CompletionResult | null {
  const word = ctx.matchBefore(/\w+/);
  if (!word || ctx.matchBefore(/\.\w*/)) return null; // not after a dot
  return { from: word.from, options: snippetOptions, validFor: /^\w*$/ };
}

// ---------------------------------------------------------------- signature help (inside a call)

const setSig = StateEffect.define<Tooltip | null>();
const sigField = StateField.define<Tooltip | null>({
  create: () => null,
  update(v, tr) {
    for (const e of tr.effects) if (e.is(setSig)) return e.value;
    return v && tr.docChanged ? { ...v, pos: tr.changes.mapPos(v.pos) } : v;
  },
  provide: (f) => showTooltip.from(f),
});

function signatureHelp() {
  let timer = 0;
  let seq = 0;
  return EditorView.updateListener.of((u) => {
    if (!u.docChanged && !u.selectionSet) return;
    clearTimeout(timer);
    const state = u.state;
    const head = state.selection.main.head;
    const before = state.doc.sliceString(Math.max(0, head - 200), head);
    // Only when the cursor is inside unclosed parentheses.
    let depth = 0;
    for (const ch of before) depth += ch === "(" ? 1 : ch === ")" ? -1 : 0;
    if (depth <= 0) {
      if (state.field(sigField)) u.view.dispatch({ effects: setSig.of(null) });
      return;
    }
    const my = ++seq;
    timer = window.setTimeout(async () => {
      const { line, col } = pos(state, head);
      const r = await bridge.call<{ signature: string | null; index: number | null; params: string[]; doc: string }>(
        "script.signature", { code: state.doc.toString(), line, col }, 3000).catch(() => null);
      if (my !== seq) return;
      if (!r?.signature) return u.view.dispatch({ effects: setSig.of(null) });
      const tip: Tooltip = {
        pos: head, above: true,
        create: () => {
          const dom = document.createElement("div");
          dom.className = "cm-sig";
          const cur = r.index !== null ? r.params[r.index] : null;
          const sig = document.createElement("div");
          // Bold the parameter being typed.
          const parts = r.signature!.split(new RegExp(`\\b(${cur ?? "\\u0000"})\\b`));
          parts.forEach((p, i) => { const el = document.createElement(i % 2 ? "b" : "span"); el.textContent = p; sig.appendChild(el); });
          dom.appendChild(sig);
          if (r.doc) { const d = document.createElement("div"); d.className = "doc"; d.textContent = r.doc.split("\n\n")[0]; dom.appendChild(d); }
          return { dom };
        },
      };
      u.view.dispatch({ effects: setSig.of(tip) });
    }, 160);
  });
}

// ---------------------------------------------------------------- hover docs

const hover = hoverTooltip(async (view, at) => {
  const w = view.state.wordAt(at);
  if (!w) return null;
  const { line, col } = pos(view.state, at);
  const r = await bridge.call<{ name: string | null; type?: string; signature?: string | null; doc?: string; value?: string | null }>(
    "script.inspect", { code: view.state.doc.toString(), line, col }, 3000).catch(() => null);
  if (!r?.name) return null;
  return {
    pos: w.from, end: w.to, above: true,
    create: () => {
      const dom = document.createElement("div");
      dom.className = "cm-hover";
      dom.textContent = [r.signature ?? `${r.name}  (${r.type})`, r.value ? `= ${r.value}` : null, r.doc || null].filter(Boolean).join("\n\n");
      return { dom };
    },
  };
}, { hoverTime: 450 });

// ---------------------------------------------------------------- lint (syntax + pyflakes)

const payloadChanged = StateEffect.define<null>();

const lint = linter(async (view): Promise<Diagnostic[]> => {
  const doc = view.state.doc;
  const r = await bridge.call<{ diagnostics: { line: number; col: number; severity: "error" | "warning"; message: string }[] }>(
    "script.lint", { code: doc.toString() }, 4000).catch(() => null);
  // What the payload checker saw at run time, on the line of the send it's about.
  const payload: Diagnostic[] = xp.get().payload.filter((n) => n.line && n.line <= doc.lines).map((n) => {
    const l = doc.line(n.line!);
    return { from: l.from + (l.text.length - l.text.trimStart().length), to: l.to, severity: n.severity === "warn" ? "warning" : "info",
      message: `${n.where}: ${n.message}`, source: "payload check" };
  });
  if (!r) return payload;
  return [...payload, ...r.diagnostics.filter((d) => d.line >= 1 && d.line <= doc.lines).map((d) => {
    const l = doc.line(d.line);
    const from = Math.min(l.to, l.from + d.col);
    const w = view.state.wordAt(from);
    return { from, to: w ? Math.max(w.to, from + 1) : Math.min(l.to, from + 1), severity: d.severity, message: d.message, source: d.message.startsWith("SyntaxError") ? "python" : "pyflakes" } as Diagnostic;
  })];
}, {
  delay: 600,
  // New payload-check notes arrive without an edit: re-lint then too.
  needsRefresh: (u) => u.transactions.some((t) => t.effects.some((e) => e.is(payloadChanged))),
});

// ---------------------------------------------------------------- the component

export function CodeEditor({ onRun, apiRef }: {
  onRun: (kind: "all" | "cursor" | "line", lines: [number, number]) => void;
  apiRef: React.MutableRefObject<EditorApi | null>;
}) {
  const host = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const runRef = useRef(onRun);
  runRef.current = onRun;
  const lines = useStore(xp, (s) => s.lines);

  useEffect(() => {
    const cursorLines = (v: EditorView): [number, number] => {
      const sel = v.state.selection.main;
      return [v.state.doc.lineAt(sel.from).number, v.state.doc.lineAt(sel.to).number];
    };
    const runKeys = Prec.highest(keymap.of([
      { key: "Mod-Enter", run: (v) => { runRef.current("all", cursorLines(v)); return true; } },
      { key: "Mod-Shift-Enter", run: (v) => { runRef.current("cursor", cursorLines(v)); return true; } },
      { key: "Shift-Enter", run: (v) => { runRef.current("line", cursorLines(v)); return true; } },
      { key: "Mod-/", run: toggleComment },
      // Tab accepts whenever the list is open, even right after it refreshed with live results
      // (CodeMirror ignores accepts for 75 ms after an update); otherwise it indents.
      { key: "Tab", run: (v) => {
        if (completionStatus(v.state) !== "active") return indentMore(v);
        if (!acceptCompletion(v)) setTimeout(() => acceptCompletion(v), 90);
        return true;
      } },
    ]));
    const view = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: xp.get().code,
        extensions: [
          // Snippet fields with the same name are edited together: that needs multiple selections.
          EditorState.allowMultipleSelections.of(true),
          // Tooltips on top of everything (not clipped by the window) and flipped below if needed.
          tooltips({ parent: document.body, position: "fixed" }),
          runKeys, lineNumbers(), statusGutter, statusField, lintGutter(), highlightActiveLineGutter(), history(), drawSelection(),
          indentOnInput(), indentUnit.of("    "), bracketMatching(), closeBrackets(), highlightActiveLine(), highlightSelectionMatches(),
          python(), syntaxHighlighting(style), theme,
          autocompletion({ override: [liveComplete, snippetComplete], activateOnTyping: true, icons: true }),
          sigField, signatureHelp(), hover, lint,
          keymap.of([...closeBracketsKeymap, ...defaultKeymap, ...searchKeymap, ...historyKeymap, ...completionKeymap]),
          EditorView.contentAttributes.of({ "data-testid": "script-editor", "aria-label": "Exploit script" }),
          EditorView.updateListener.of((u) => { if (u.docChanged) setCode(u.state.doc.toString()); }),
        ],
      }),
    });
    viewRef.current = view;
    apiRef.current = {
      view,
      cursorLines: () => cursorLines(view),
      insertSnippet: (template) => {
        const sel = view.state.selection.main;
        // On its own line: start a new line unless the cursor line is empty.
        const line = view.state.doc.lineAt(sel.head);
        const prefix = line.text.trim() && sel.from === sel.to ? "\n" : "";
        const at = prefix ? line.to : sel.from;
        snippet(prefix + template)(view, { label: "" } as Completion, at, prefix ? at : sel.to);
        view.focus();
      },
    };
    // Code changed from outside (→ script buttons, a new binary): replace the document.
    const un = xp.subscribe(() => {
      const code = xp.get().code;
      if (code !== view.state.doc.toString()) view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: code } });
    });
    return () => { un(); view.destroy(); viewRef.current = null; apiRef.current = null; };
  }, [apiRef]);

  useEffect(() => { viewRef.current?.dispatch({ effects: setStatus.of(lines) }); }, [lines]);
  const payload = useStore(xp, (s) => s.payload);
  useEffect(() => {
    const v = viewRef.current;
    if (!v) return;
    v.dispatch({ effects: payloadChanged.of(null) });
    forceLinting(v);
  }, [payload]);

  return <div className="script-cm" ref={host} />;
}
