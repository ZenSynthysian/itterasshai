"""Feedback round 1 in a real browser: other functions' disassembly, stepping into user functions,
the Variables window, configurable disassembly lines, i3-style panel focus, going backwards."""

from __future__ import annotations

import os

import pytest

from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401

RET2WIN = os.path.expanduser("~/Documents/ctf/ropemporium/ret2win/ret2win")
need_ret2win = pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")

CUR = f"(() => {{ const d = {APP}.slices.disasm; const i = d.insns[d.current]; return i ? [i.addr, i.sym || ''] : null; }})()"


def console(page, line: str):
    page.locator("[data-console] .xterm-helper-textarea").focus()
    page.keyboard.type(line)
    page.keyboard.press("Enter")


def palette(page, text: str):
    page.keyboard.press("Control+k")
    page.get_by_test_id("palette").wait_for()
    page.keyboard.type(text)


@need_ret2win
def test_f7_steps_into_user_functions_and_over_library_calls(session):
    page = session(RET2WIN)
    sid = start_at_main(page)
    seen = []
    for _ in range(40):
        page.keyboard.press("F7")
        sid = stopped(page, sid)
        addr, sym = page.evaluate(CUR)
        seen.append(sym)
        assert sym.startswith(("main", "pwnme")), f"F7 left the binary's code: {seen}"
        if sym.startswith("pwnme"):
            break
    assert seen[-1].startswith("pwnme"), seen
    page.screenshot(path=f"{SHOTS}/fb1-step-into.png")


@need_ret2win
def test_whole_function_view_and_click_a_call_target(session):
    page = session(RET2WIN)
    start_at_main(page)
    body = page.get_by_test_id("disasm-body")
    assert body.get_attribute("data-view") == "function"
    rows = page.locator("[data-panel=disasm] .row")
    assert rows.first.get_attribute("data-addr") == page.evaluate(f"{APP}.slices.disasm.func.start")
    assert rows.count() > 15  # all of main, not a window around pc
    page.locator("[data-panel=disasm] .ptr", has_text="pwnme").first.click()
    page.get_by_test_id("disasm-pinned").wait_for()
    page.wait_for_function("document.querySelector('[data-panel=disasm] .row .sym').textContent.includes('pwnme')")
    assert "pwnme" in page.get_by_test_id("disasm-pinned").inner_text()
    page.mouse.move(5, 5)  # no hover card in the shot
    page.screenshot(path=f"{SHOTS}/fb1-pinned-function.png")
    page.keyboard.press("Escape")
    page.wait_for_function(f"{UI}.disasmNav.length === 0")
    page.wait_for_function("document.querySelector('[data-panel=disasm] .row .sym').textContent.includes('main')")


@need_ret2win
def test_palette_finds_functions_and_opens_them(session):
    page = session(RET2WIN)
    start_at_main(page)
    palette(page, "ret2win")
    item = page.locator("[data-item^='fn-']").first
    item.wait_for()
    assert "ret2win" in item.inner_text()
    page.keyboard.press("Enter")
    page.wait_for_function(f"{UI}.disasmNav.length === 1 && !{UI}.paletteOpen")
    page.wait_for_function("document.querySelector('[data-panel=disasm] .row .sym').textContent.includes('ret2win')")
    assert page.evaluate(f"{UI}.focusedPanel") == "disasm"
    palette(page, "pwnme")
    page.locator("[data-item^='fn-']").first.wait_for()
    page.keyboard.press("Shift+Enter")
    page.get_by_test_id("disasm-window").wait_for()
    page.wait_for_function("document.querySelector('[data-testid=disasm-window] .section').textContent.startsWith('pwnme')")
    # b <function> adds a breakpoint
    page.keyboard.press("Alt+w")
    palette(page, "b pwnme")
    page.locator("[data-item=bp-add]").wait_for()
    page.keyboard.press("Enter")
    page.wait_for_function(f"{APP}.breakpoints.some(b => (b.location || '').includes('pwnme'))")


def test_near_view_line_count_is_configurable_and_persists(session):
    page = session("calls")
    start_at_main(page)
    page.get_by_test_id("disasm-mode-near").click()
    page.wait_for_function(f"{UI}.disasmMode === 'near'")
    page.locator("[data-panel=disasm] [aria-label='More lines']").click()
    page.locator("[data-panel=disasm] [aria-label='More lines']").click()
    page.wait_for_function(f"{UI}.disasmLines === 31")
    page.wait_for_function("document.querySelectorAll('[data-panel=disasm] .row').length >= 28")
    palette(page, ":disasm lines 9")
    page.keyboard.press("Enter")
    page.wait_for_function(f"{UI}.disasmLines === 9")
    page.wait_for_function("document.querySelectorAll('[data-panel=disasm] .row').length <= 9")
    assert '"disasmLines":9' in page.evaluate("localStorage.getItem('itt.ui')")


@need_ret2win
def test_variables_window_shows_frame_layout_and_overflow(session):
    page = session(RET2WIN)
    sid = start_at_main(page)
    console(page, "tbreak *pwnme+92")
    page.keyboard.press("F5")
    # pwnme waits for input on read(): it stops on that call, at pwnme+92.
    sid = stopped(page, sid)
    page.wait_for_function(f"{APP}.slices.disasm.insns[{APP}.slices.disasm.current].sym === 'pwnme+92'", timeout=20000)
    palette(page, "vars")
    page.keyboard.press("Enter")
    page.get_by_test_id("vars").wait_for()
    hint = page.get_by_test_id("overflow-hint").first
    hint.wait_for()
    text = hint.inner_text()
    assert "read" in text and "var_20" in text and "0x38" in text and "offset 40" in text, text
    assert page.locator("[data-testid=frame-table] tr[data-var='saved rip']").count() == 1
    page.wait_for_timeout(500)  # let the window's open animation finish
    page.screenshot(path=f"{SHOTS}/fb1-variables.png")
    page.get_by_role("tab", name="Globals").click()
    page.locator("[data-testid=globals-table] tr[data-var=stdout]").wait_for()


def test_alt_arrows_move_focus_between_panels(session):
    page = session("calls")
    start_at_main(page)
    page.locator("[data-console] .xterm-helper-textarea").focus()
    page.wait_for_function(f"{UI}.focusedPanel === 'console'")
    for key, want in [("Alt+ArrowUp", "disasm"), ("Alt+ArrowLeft", "regs"), ("Alt+j", "backtrace"),
                      ("Alt+l", "console"), ("Alt+ArrowRight", "memory"), ("Alt+k", "stack"), ("Alt+h", "disasm")]:
        page.keyboard.press(key)
        page.wait_for_function(f"{UI}.focusedPanel === '{want}'", timeout=3000)
    # The focused panel scrolls with the keyboard (the whole function is taller than the panel).
    page.keyboard.press("PageDown")
    page.wait_for_function("document.querySelector('[data-testid=disasm-body]').scrollTop > 0")
    # Into a floating window and back out.
    palette(page, "breakpoints")
    page.keyboard.press("Enter")
    page.get_by_test_id("window-breakpoints").wait_for()
    page.wait_for_function(f"{UI}.focusedWindow !== null")
    page.keyboard.press("Alt+ArrowDown")  # out of the window, into the dock below it
    page.wait_for_function(f"{UI}.focusedWindow === null")
    page.keyboard.press("Alt+ArrowUp")  # and back up into it
    page.wait_for_function(f"{UI}.focusedWindow !== null")
    page.locator("[data-panel=disasm] .phead").click()
    page.wait_for_function(f"{UI}.focusedWindow === null")
    page.keyboard.press("Escape")
    # The console never received the Alt+Arrow escape sequences.
    assert "[1;3" not in page.evaluate("document.querySelector('[data-console] .xterm-rows').innerText")


def test_history_shows_earlier_stops_without_rerunning(session):
    page = session("calls")
    sid = start_at_main(page)
    first_pc = page.evaluate(f"{APP}.pc")
    for _ in range(3):
        page.keyboard.press("F10")
        sid = stopped(page, sid)
        page.wait_for_timeout(250)  # let a smooth scroll finish
        g = page.evaluate(GAP)
        if g["canScroll"]:
            assert g["gap"] >= 2 * 22, g  # pc keeps two rows of margin above the bottom edge
    live_pc = page.evaluate(f"{APP}.pc")
    page.locator("[data-panel=disasm] .phead").click()
    for _ in range(3):
        page.keyboard.press("Alt+[")
    page.get_by_test_id("history-chip").wait_for()
    assert "3 stops back" in page.get_by_test_id("history-chip").inner_text()
    marker_addr = page.evaluate("document.querySelector('[data-panel=disasm] .row.cur')?.dataset.addr")
    assert marker_addr == first_pc != live_pc
    page.screenshot(path=f"{SHOTS}/fb1-history.png")
    page.keyboard.press("Escape")
    page.wait_for_function(f"{APP}.historyAt === null")
    assert page.evaluate("document.querySelector('[data-panel=disasm] .row.cur')?.dataset.addr") == live_pc


def test_record_then_reverse_step_with_keys(session):
    page = session("calls")
    sid = start_at_main(page)
    page.get_by_test_id("record-chip").click()
    page.wait_for_function(f"{APP}.record.active")
    for _ in range(2):
        page.keyboard.press("F7")  # source stepping: into add()
        sid = stopped(page, sid)
    line = lambda: page.evaluate(f"{APP}.slices.disasm.source.line")
    fwd = line()
    page.keyboard.press("Control+F7")
    sid = stopped(page, sid)
    assert line() < fwd
    page.wait_for_function(f"{APP}.record.replaying")
    assert "REPLAY" in page.get_by_test_id("record-chip").inner_text()
    page.screenshot(path=f"{SHOTS}/fb1-reverse.png")


def test_key_check_window_records_keys_without_acting(session):
    page = session("calls")
    sid = start_at_main(page)
    palette(page, "key check")
    page.keyboard.press("Enter")
    page.get_by_test_id("keycheck").wait_for()
    page.keyboard.press("F7")
    page.locator(".keycell.ok[data-key=F7]").wait_for()
    page.wait_for_timeout(500)
    assert page.evaluate(f"{APP}.stopId") == sid  # F7 was only recorded, not run
    page.keyboard.press("Alt+w")
    page.wait_for_function(f"!{UI}.keyTest")


GAP = """(() => { const el = document.querySelector('[data-testid=disasm-body]'); const b = el.getBoundingClientRect();
    const r = document.querySelector('[data-panel=disasm] .row.cur').getBoundingClientRect();
    return { gap: b.bottom - r.bottom, canScroll: el.scrollTop < el.scrollHeight - el.clientHeight - 1 }; })()"""


def test_stepping_near_the_bottom_does_not_jump_to_the_top(session):
    """Regression: each step swapped the rows for the "Running…" card for a moment, which reset
    the scroll to the top, then the panel glided back down: dizzying. Now the scroll only moves
    as much as needed, in the stepping direction."""
    page = session("calls")
    page.set_viewport_size({"width": 1440, "height": 640})  # a short panel: main doesn't fit
    sid = start_at_main(page)
    page.evaluate("""(() => {
        const el = document.querySelector('[data-testid=disasm-body]');
        window.__sc = []; window.__np = false;
        el.addEventListener('scroll', () => window.__sc.push(el.scrollTop));
        new MutationObserver(() => { if (document.querySelector('[data-testid=no-process]')) window.__np = true; })
            .observe(el, { childList: true, subtree: true });
    })()""")
    page.locator("[data-panel=disasm] .phead").click()
    for _ in range(40):  # through main with F10 (calls are stepped over), stopping at its `ret`
        if page.evaluate(f"{APP}.slices.disasm.insns[{APP}.slices.disasm.current].is_ret"):
            break
        page.keyboard.press("F10")
        sid = stopped(page, sid)
    page.wait_for_timeout(400)
    sc = page.evaluate("window.__sc")
    assert sc and max(sc) > 0, "the panel never had to scroll: make the viewport shorter"
    assert not page.evaluate("window.__np"), "the Running… card appeared during a step"
    first = next(i for i, v in enumerate(sc) if v > 0)
    assert all(b >= a - 1 for a, b in zip(sc[first:], sc[first + 1:])), sc  # only ever moves down
    assert min(sc[first:]) > 0, sc  # never back to the top
    assert page.evaluate(GAP)["gap"] >= 0  # at main's last instruction: fully visible
