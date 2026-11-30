"""The core UI in a real browser: start, step, panels, palette, windows, zoom, themes, Program I/O."""

from __future__ import annotations

import json
import os
import statistics

import pytest

from tests.integration.gdb_pty import ROOT
from tests.integration.test_launcher_m2 import Launcher

ENGINE = os.environ.get("ITT_BROWSER", "chromium")
SHOTS = os.path.join(ROOT, "docs", "screenshots", ENGINE)  # per engine: Zen is Gecko, so look at both
ARTIFACTS = os.path.join(ROOT, "tests", "e2e", "artifacts")
os.makedirs(SHOTS, exist_ok=True)

APP = "window.__itt.app.get()"
UI = "window.__itt.ui.get()"


@pytest.fixture
def session(tmp_path, browser, request):
    made = []

    def start(binary="overflow", *args):
        L = Launcher(tmp_path, binary, *args)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(L.info["url"])
        page.wait_for_function(f"{APP}.bridgeUp && document.querySelector('[data-console]').innerText.includes('pwndbg>')", timeout=30000)
        made.append((L, page, errors))
        return page

    yield start
    rep = getattr(request.node, "rep_call", None)
    if rep is not None and rep.failed:
        for L, page, errors in made:
            try:
                print(f"\n=== GDB dump for {request.node.name} ===\n{dump_gdb(page)}")
            except Exception as e:  # noqa: BLE001
                print("dump failed:", e)
    for L, page, errors in made:
        page.close()
        L.close()
        assert not errors, errors


def stopped(page, after: int = 0, timeout=30000) -> int:
    """Wait until a stop newer than `after` has regs+disasm+stack, return its stop id."""
    try:
        page.wait_for_function(
            f"(() => {{ const s = {APP}; return s.state === 'stopped' && s.stopId > {after} &&"
            " ['regs','disasm','stack'].every(n => s.meta[n] && s.meta[n].stopId === s.stopId); })()", timeout=timeout)
    except Exception:
        raise AssertionError(f"no stop after #{after}\n{dump_gdb(page)}") from None
    return page.evaluate(f"{APP}.stopId")


def dump_gdb(page) -> str:
    """Diagnostics for a stuck GDB: app state, and every Python thread's stack in GDB (the bridge
    prints them to the console on SIGUSR1 when ITTERASSHAI_DEBUG_DUMP is set; conftest sets it)."""
    import signal
    import subprocess
    import time

    state = page.evaluate(f"JSON.stringify({{state: {APP}.state, stopId: {APP}.stopId, pc: {APP}.pc, io: {APP}.io, pid: {APP}.hello && {APP}.hello.pid,"
                          " xp: window.__itt.xp && (({running, run, lines}) => ({running, run, lines}))(window.__itt.xp.get()), toast: window.__itt.ui.get().toast})")
    before = page.evaluate("document.querySelector('[data-console] .xterm-rows')?.textContent || ''")
    # Tests run one session at a time, so every GDB running our boot.py is this test's.
    for pid in subprocess.run(["pgrep", "-f", "bridge/boot.py"], capture_output=True, text=True).stdout.split():
        try:
            os.kill(int(pid), signal.SIGUSR1)
        except OSError:
            pass
    time.sleep(1.5)
    console = page.evaluate("document.querySelector('[data-console] .xterm-rows')?.textContent || ''")
    return f"app={state}\nconsole before the dump:\n{before[-3000:]}\nstack dump:\n{console[len(before) - 200:][-4000:]}"


def start_at_main(page) -> int:
    page.keyboard.press("F5")
    return stopped(page)


def marker_y(page) -> float:
    return page.evaluate("""(() => { const m = document.querySelector('[data-testid=pc-marker]');
        return new DOMMatrixReadOnly(getComputedStyle(m).transform).m42; })()""")


def test_dusk_is_default_theme(session):
    page = session()
    assert page.evaluate("document.documentElement.dataset.theme") == "dusk"
    assert page.evaluate("getComputedStyle(document.body).backgroundColor") == "rgb(15, 26, 56)"
    assert page.get_by_test_id("no-process").is_visible()


def test_ni_three_times_marker_slides_and_registers_flash(session):
    """Break, `ni` x3: the disasm marker moves and changed registers are highlighted."""
    page = session()
    sid = start_at_main(page)
    page.screenshot(path=f"{SHOTS}/m3-stopped.png")
    ys, pcs = [marker_y(page)], [page.evaluate(f"{APP}.pc")]
    for _ in range(3):
        page.keyboard.press("F10")
        sid = stopped(page, sid)
        page.wait_for_timeout(400)  # let the spring settle
        ys.append(marker_y(page))
        pcs.append(page.evaluate(f"{APP}.pc"))
        flashing = page.eval_on_selector_all(".row.changed.flash[data-reg]", "els => els.map(e => e.dataset.reg)")
        assert "rip" in flashing, flashing
    assert len(set(pcs)) == 4, pcs
    assert ys[1] > ys[0] and ys[2] > ys[1] and ys[3] > ys[2], ys  # anchored window: marker moves down
    # The highlight band sits exactly on the current row (it once drew 6 px low: padding counted twice).
    gap = page.evaluate("""(() => { const m = document.querySelector('[data-testid=pc-marker]').getBoundingClientRect();
        const r = document.querySelector('[data-panel=disasm] .row.cur').getBoundingClientRect(); return [m.top - r.top, m.height - r.height]; })()""")
    assert abs(gap[0]) < 1 and abs(gap[1]) < 1, gap
    page.screenshot(path=f"{SHOTS}/m3-after-ni.png")


def test_click_stack_pointer_opens_memory_at_that_address(session):
    page = session()
    start_at_main(page)
    ptr = page.locator(".tele .ptr").first
    addr = ptr.get_attribute("data-addr")
    ptr.click()
    page.wait_for_function(f"document.querySelector('[data-testid=hexview]').dataset.addr === '{addr}'")
    assert page.evaluate(f"{UI}.memoryExpr") == addr
    ptr.click(modifiers=["Shift"])
    page.get_by_test_id("window-memory").wait_for()


def test_palette_opens_window_and_keys_close_it(session):
    page = session()
    start_at_main(page)
    page.keyboard.press("Control+k")
    page.get_by_test_id("palette").wait_for()
    page.keyboard.type("heap")
    page.wait_for_timeout(400)  # let the 140 ms open animation settle before the screenshot
    page.screenshot(path=f"{SHOTS}/m3-palette.png")
    page.keyboard.press("Enter")
    page.get_by_test_id("window-heap").wait_for()
    page.wait_for_function("document.querySelector('[data-testid=heap]') || document.querySelector('[data-testid=heap-empty]')")
    page.wait_for_function("!document.querySelector('[data-testid=palette]')")  # after its exit animation
    page.keyboard.press("Control+k")
    page.keyboard.type("mem rsp+0x40")
    page.keyboard.press("Enter")
    page.get_by_test_id("window-memory").wait_for()
    page.wait_for_timeout(400)
    page.screenshot(path=f"{SHOTS}/m3-windows.png")
    assert page.evaluate(f"{UI}.windows.length") == 2
    page.keyboard.press("Alt+1")
    assert page.evaluate(f"{UI}.focusedWindow").startswith("heap")
    page.keyboard.press("Control+`")
    assert page.evaluate(f"{UI}.focusedWindow").startswith("memory")
    page.keyboard.press("Alt+w")
    page.wait_for_function(f"{UI}.windows.length === 1")
    page.keyboard.press("Escape")  # window → console focus
    assert page.evaluate(f"{UI}.focusedWindow") is None
    page.keyboard.press("Control+k")
    page.get_by_test_id("palette").wait_for()
    page.keyboard.press("Escape")
    page.wait_for_function("!document.querySelector('[data-testid=palette]')")


def test_palette_prefixes(session):
    page = session()
    start_at_main(page)
    page.keyboard.press("Control+k")
    page.keyboard.type(": theme sakura")
    page.keyboard.press("Enter")
    page.wait_for_function("document.documentElement.dataset.theme === 'sakura'")
    page.keyboard.press("Control+k")
    page.keyboard.type("@ main")
    page.wait_for_function("[...document.querySelectorAll('.pal-item .d')].some(e => e.innerText.includes('main') && e.innerText.includes('code'))")
    page.keyboard.press("Enter")
    page.wait_for_function(f"{UI}.memoryExpr === 'main'")
    page.keyboard.press("Control+k")
    page.keyboard.type("> p 40+2")
    page.keyboard.press("Enter")
    page.wait_for_function("document.querySelector('[data-console]').innerText.includes('= 0x2a')")  # pwndbg prints hex


def test_alt_z_zooms_focused_panel_and_esc_restores(session):
    page = session()
    start_at_main(page)
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("Alt+z")
    page.get_by_test_id("zoom-badge").wait_for()
    page.wait_for_timeout(600)
    dock = page.locator(".dock").bounding_box()
    panel = page.locator("[data-panel=disasm]").bounding_box()
    assert panel["width"] > dock["width"] * 0.9 and panel["height"] > dock["height"] * 0.9
    # Function view (default): zoom shows the whole function. Near view: zoom asks for more context.
    assert page.get_by_test_id("disasm-body").get_attribute("data-view") == "function"
    n_fn = page.locator("[data-panel=disasm] .row").count()
    assert page.evaluate(f"{APP}.slices.disasm.func.name") == "main" and n_fn >= 20
    page.get_by_test_id("disasm-mode-near").click()
    page.wait_for_function("document.querySelectorAll('[data-panel=disasm] .row').length > 40")
    page.screenshot(path=f"{SHOTS}/m3-zoom.png")
    page.keyboard.press("Escape")
    page.wait_for_function(f"{UI}.zoom === null")


def test_program_io_pane_shares_pty_with_pwnio(session):
    page = session()
    sid = start_at_main(page)
    page.get_by_role("tab", name="Program I/O").click()
    page.keyboard.press("F5")  # continue & → prints the prompt, blocks in gets()
    page.wait_for_function("document.querySelector('[data-testid=program-io]').innerText.includes(\"What's your name?\")", timeout=20000)
    page.locator("[data-testid=program-io] .xterm-helper-textarea").focus()
    page.keyboard.type("AAAA")
    page.keyboard.press("Enter")
    page.wait_for_function("document.querySelector('[data-testid=program-io]').innerText.includes('Hello AAAA')", timeout=20000)
    page.wait_for_function(f"{APP}.state === 'exited'", timeout=20000)
    page.wait_for_function("document.querySelector('[data-testid=dock]').classList.contains('stale')")  # last-stop data dims
    page.screenshot(path=f"{SHOTS}/m3-program-io.png")


def test_console_typing_and_gutter_breakpoint(session):
    page = session()
    start_at_main(page)
    page.locator("[data-console] .xterm-helper-textarea").focus()
    page.keyboard.type("p 6*7")
    page.keyboard.press("Enter")
    page.wait_for_function("document.querySelector('[data-console]').innerText.includes('= 0x2a')")  # pwndbg prints hex
    row = page.locator(".disasm .row").nth(12)
    addr = row.get_attribute("data-addr")
    row.locator(".gut").click()
    page.wait_for_function(f"{APP}.breakpoints.some(b => b.addrs.includes('{addr}'))")
    assert row.locator(".bp").count() == 1


def test_stop_to_paint_timing(session):
    """Measure stop → painted panels (target: one 16 ms frame for regs/disasm/stack)."""
    page = session()
    sid = start_at_main(page)
    for _ in range(12):
        page.keyboard.press("F10")
        sid = stopped(page, sid)
        page.wait_for_timeout(250)
    samples = page.evaluate("window.__ittPerf")[1:]
    render = sorted(s["render"] for s in samples)
    total = sorted(s["total"] for s in samples)
    result = {
        "n": len(samples),
        "render_ms": {"p50": statistics.median(render), "p95": render[int(len(render) * 0.95) - 1], "max": render[-1]},
        "stop_to_paint_ms": {"p50": statistics.median(total), "p95": total[int(len(total) * 0.95) - 1], "max": total[-1]},
    }
    os.makedirs(ARTIFACTS, exist_ok=True)
    with open(f"{ARTIFACTS}/perf-{ENGINE}.json", "w") as f:
        json.dump(result, f, indent=2)
    assert result["stop_to_paint_ms"]["p50"] < 250, result  # sanity bound, not the budget


def test_rapid_stepping_turns_effects_off(session):
    page = session()
    sid = start_at_main(page)
    for _ in range(8):
        page.keyboard.press("F10")
        page.wait_for_timeout(60)
    page.wait_for_function(f"{APP}.rapid === true || document.documentElement.classList.contains('motion-off')", timeout=10000)


CTF = os.path.expanduser("~/Documents/ctf")


def _wait_or_dump(page, js: str, timeout: int):
    """wait_for_function, but on timeout fail with the debugger state and console tail (for rare flakes)."""
    try:
        page.wait_for_function(js, timeout=timeout)
    except Exception:  # noqa: BLE001
        state = page.evaluate(f"JSON.stringify({{state: {APP}.state, reason: {APP}.reason, pc: {APP}.pc, stopId: {APP}.stopId, io: {APP}.io}})")
        console = page.evaluate("document.querySelector('[data-console] .xterm-rows')?.innerText || ''")
        raise AssertionError(f"timed out; app={state}\nconsole tail:\n{console[-1500:]}") from None


START_SAMPLES = [
    # (binary, expected stop): F5 must leave the program *stopped* early, for every kind of binary.
    ("bostonkeyparty2016/simple-calc-5/simplecalc", "main"),        # static, has main
    ("csawctf2017quals/pilot/pilot", "binary"),                      # dynamic, stripped → hop to main
    ("crackmes/gettingstartedkeygen/getting_started_keygen", "binary"),  # PIE, stripped → hop to main
    ("crackmes/nasmcrack/nasm_crack", "entry"),                      # static asm, no main
]


@pytest.mark.parametrize("rel,expect", START_SAMPLES, ids=[s[0].split("/")[-1] for s in START_SAMPLES])
def test_f5_stops_early_on_ctf_binaries(session, rel, expect):
    path = f"{CTF}/{rel}"
    if not os.path.exists(path):
        pytest.skip(f"{path} not present")
    page = session(path)
    page.keyboard.press("F5")
    sid = stopped(page, timeout=40000)
    if expect == "binary":  # stopped in __libc_start_main first, then hopped into the binary's code
        _wait_or_dump(page, 
            f"(() => {{ const s = {APP}; const pc = BigInt(s.pc || 0); const pages = s.slices.vmmap?.pages || [];"
            f" const p = pages.find(p => BigInt(p.start) <= pc && pc < BigInt(p.end));"
            # pc inside the binary itself is the proof: the __libc_start_main stop has pc in libc.
            # (Not `stopId > sid`: under load the first stop we observe may already be the hop's.)
            f" return s.state === 'stopped' && p && p.objfile.endsWith('{rel.split('/')[-1]}'); }})()",
            30000)
    else:
        sym = page.evaluate(f"(() => {{ const d = {APP}.slices.disasm; return d.insns[d.current].sym; }})()") or ""
        assert sym.startswith("main" if expect == "main" else "_start"), sym
    assert page.evaluate(f"{APP}.io.tube") is not None  # still pio-managed: Program I/O works


def _free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_preferences_survive_a_new_session(tmp_path, browser):
    """Same port → same origin → theme/layout from yesterday's session still apply."""
    port = _free_port()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    try:
        first = Launcher(tmp_path, "overflow", port=port)
        page = ctx.new_page()
        page.goto(first.info["url"])
        page.wait_for_function(f"{APP}.bridgeUp", timeout=30000)
        page.keyboard.press("Control+k")
        page.keyboard.type(": theme sakura")
        page.keyboard.press("Enter")
        page.wait_for_function("document.documentElement.dataset.theme === 'sakura'")
        old_url = first.info["url"]
        page.close()
        first.close()

        second = Launcher(tmp_path, "overflow", port=port)
        page = ctx.new_page()
        page.goto(second.info["url"])
        page.wait_for_function(f"{APP}.bridgeUp", timeout=30000)
        assert page.evaluate("document.documentElement.dataset.theme") == "sakura"
        page.goto(old_url)  # a link from the old session, e.g. browser history
        assert "old session" in page.content()
        page.close()
        second.close()
    finally:
        ctx.close()


def test_reload_with_heap_open_does_not_keep_heap_running(session):
    page = session()
    sid = start_at_main(page)
    page.get_by_role("tab", name="Heap").click()
    page.wait_for_function(f"{APP}.meta.heap && {APP}.meta.heap.stopId === {APP}.stopId")
    page.reload()  # never sends slices.want off
    page.wait_for_function(f"{APP}.bridgeUp && {APP}.state === 'stopped'", timeout=30000)
    sid = page.evaluate(f"{APP}.stopId")
    page.keyboard.press("F10")
    sid = stopped(page, sid)
    page.wait_for_timeout(300)
    assert page.evaluate(f"!{APP}.meta.heap || {APP}.meta.heap.stopId < {APP}.stopId")


def test_f5_before_the_ui_knows_pwnio_is_loaded(session):
    """Regression: F5 right after connecting, before io.status arrived, took the non-pio path
    (`starti`) and never hopped to a stripped binary's main. Now it asks the bridge."""
    path = f"{CTF}/csawctf2017quals/pilot/pilot"
    if not os.path.exists(path):
        pytest.skip(f"{path} not present")
    page = session(path)
    page.evaluate(f"window.__itt.app.set({{io: {{available: false, tube: null}}}})")  # as if io.status hadn't arrived
    page.keyboard.press("F5")
    stopped(page, timeout=40000)
    _wait_or_dump(page,
        f"(() => {{ const s = {APP}; const pc = BigInt(s.pc || 0); const pages = s.slices.vmmap?.pages || [];"
        f" const p = pages.find(p => BigInt(p.start) <= pc && pc < BigInt(p.end));"
        f" return s.state === 'stopped' && p && p.objfile.endsWith('pilot'); }})()", 30000)
    assert page.evaluate(f"{APP}.io.available") is True
