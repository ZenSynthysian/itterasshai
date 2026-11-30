// Seccomp viewer (bridge core_plugins/seccomp.py): the filter the program installed, caught as it
// was installed, as a table of verdicts per syscall, with hints (ORW, x32/32-bit gaps).

import { useEffect, useState } from "react";
import { bridge } from "../lib/conn";
import { useStore } from "../lib/store";
import { app } from "../state/app";

interface Row { nr: number; name: string; verdict: string; depends: boolean; variants: string[] | null }
interface Caught { index: number; via: string; insns: number; caller: string; caller_sym: string | null; default: string; hints: string[];
  watch: Row[]; exceptions: Row[]; table: Row[]; disasm: string | null }
interface Status { pid: number | null; proc: { mode: string | null; filters: number | null; no_new_privs: boolean | null }; caught: Caught[]; armed: boolean; tool: string | null }

const tone = (v: string) => (v === "ALLOW" ? "ok" : v.startsWith("ERRNO") ? "warn" : v.startsWith("KILL") ? "danger" : "muted");

export function SeccompView() {
  const stopId = useStore(app, (s) => (s.state === "stopped" ? s.stopId : -1));
  const [st, setSt] = useState<Status | null>(null);
  const [all, setAll] = useState(false);
  const [dis, setDis] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    void bridge.call<Status>("seccomp.status", {}, 30_000).then((r) => live && setSt(r), (e) => live && setErr(e.message));
    return () => { live = false; };
  }, [stopId]);
  if (err) return <div className="err">{err}</div>;
  if (!st) return <div className="empty">…</div>;
  const p = st.proc;
  return (
    <div className="seccomp" data-testid="seccomp">
      <div className="section sc-status">
        {st.pid ? <>
          <span>process {st.pid}: seccomp <b className={p.mode === "filter" ? "c-warn" : "c-muted"}>{p.mode ?? "?"}</b></span>
          {p.filters !== null && <span className="c-muted"> · {p.filters} filter{p.filters === 1 ? "" : "s"}</span>}
          {p.no_new_privs !== null && <span className="c-muted"> · no_new_privs {p.no_new_privs ? "on" : "off"}</span>}
        </> : <span className="c-muted">no process</span>}
      </div>
      {!st.caught.length && (
        <div className="empty" data-testid="seccomp-none">{p.mode === "filter"
          ? "A filter is active, but it was installed before Itterasshai could catch it (or by a raw syscall). Restart the program to catch it as it's installed."
          : "No filter caught yet. Filters installed with prctl() or seccomp()/libseccomp are caught as the program runs."}</div>
      )}
      {st.caught.map((f) => (
        <div key={f.index} className="sc-filter" data-testid="seccomp-filter">
          <div className="section">filter {f.index + 1}: {f.insns} instructions, installed by {f.via}() from {f.caller_sym ?? f.caller} · default <b className={`c-${tone(f.default)}`}>{f.default}</b></div>
          {f.hints.map((h, i) => <div key={i} className="sc-hint">→ {h}</div>)}
          <table className="grid sc-table">
            <tbody>
              {(all ? f.table : [...f.watch, ...f.exceptions.filter((x) => !f.watch.some((w) => w.nr === x.nr))]).map((r) => (
                <tr key={r.nr} data-syscall={r.name}>
                  <td className="mono c-muted">{r.nr}</td>
                  <td className="mono b">{r.name}</td>
                  <td className={`mono c-${tone(r.verdict)}`}>{r.depends ? (r.variants ?? []).join(" / ") : r.verdict}</td>
                  <td className="c-muted">{r.depends ? "depends on the arguments" : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="sc-bar">
            <button className="tbtn" onClick={() => setAll(!all)}>{all ? "common syscalls only" : `all ${f.table.length} syscalls`}</button>
            {f.disasm && <button className={`tbtn ${dis ? "on" : ""}`} onClick={() => setDis(!dis)}>BPF (seccomp-tools)</button>}
          </div>
          {dis && f.disasm && <pre className="sc-dis mono">{f.disasm}</pre>}
        </div>
      ))}
    </div>
  );
}
