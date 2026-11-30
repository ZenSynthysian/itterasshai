// Notes per binary + the session's timeline, and the writeup built from them.

import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { clearEvents, notes, removeEvent, setNotes } from "../lib/notes";
import { useStore } from "../lib/store";
import { buildWriteup } from "../lib/writeup";
import { toast } from "../state/ui";

export function NotesView() {
  const st = useStore(notes, (s) => s);
  const [text, setText] = useState(st.text);
  const [wu, setWu] = useState<{ markdown: string; path: string } | null>(null);
  const [confirm, setConfirm] = useState(false);
  useEffect(() => { setText(st.text); }, [st.key]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { const t = setTimeout(() => { if (text !== notes.get().text) setNotes(text); }, 400); return () => clearTimeout(t); }, [text]);
  const save = async (overwrite: boolean) => {
    if (!wu) return;
    try {
      const r = await bridge.call<{ path: string; written: boolean; exists: boolean }>("script.export", { path: wu.path, content: wu.markdown, overwrite });
      if (!r.written && r.exists) return setConfirm(true);
      setConfirm(false);
      toast(`Saved ${r.path}`);
    } catch (e) { toast((e as Error).message, "danger"); }
  };
  return (
    <div className="notes" data-testid="notes">
      <textarea value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} data-testid="notes-text" aria-label="Notes"
        placeholder={"Notes for this binary (markdown): the bug, offsets, leaks, ideas…\nSaved in this browser, per binary."} />
      <div className="section notes-head">
        <span>timeline</span><span className="c-muted"> · recorded by itself: crashes, script runs, payload warnings, seccomp, remote runs</span>
        <span className="spacer" />
        {st.events.length > 0 && <button className="tbtn" onClick={clearEvents}>clear</button>}
      </div>
      <ul className="notes-tl" data-testid="notes-timeline">
        {st.events.length === 0 && <li className="c-muted">Nothing yet.</li>}
        {st.events.map((e) => (
          <li key={e.t} data-kind={e.kind}>
            <span className="c-muted mono">{new Date(e.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
            <b className={`k-${e.kind}`}>{e.kind}</b> <span>{e.text}</span>
            <button className="iconbtn" aria-label="Remove" onClick={() => removeEvent(e.t)}>×</button>
          </li>
        ))}
      </ul>
      <div className="notes-bar">
        <button className="tbtn primary" data-testid="writeup-build" onClick={() => { setNotes(text); void buildWriteup().then(setWu, (e) => toast(e.message, "danger")); }}>Writeup ▸</button>
        {wu && <>
          <input value={wu.path} onChange={(e) => setWu({ ...wu, path: e.target.value })} aria-label="Writeup path" spellCheck={false} />
          <button className="tbtn" onClick={() => void save(false)} data-testid="writeup-save">Save</button>
          <button className="tbtn" onClick={() => { void navigator.clipboard.writeText(wu.markdown); toast("Copied"); }}>Copy</button>
          {confirm && <button className="tbtn danger" onClick={() => void save(true)}>Replace the existing file</button>}
        </>}
      </div>
      {wu && <pre className="notes-wu mono" data-testid="writeup">{wu.markdown}</pre>}
    </div>
  );
}
