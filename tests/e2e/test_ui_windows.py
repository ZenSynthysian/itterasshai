"""Window manager: minimize into the top bar, the manager dropdown (button, Alt+0, keys),
Ctrl+` like Alt+Tab, tiling, and windows coming back after a reload."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main  # noqa: F401

FOCUSED_KIND = f"(() => {{ const s = {UI}; const w = s.windows.find(w => w.id === s.focusedWindow); return w ? w.kind : null; }})()"


def open_win(page, query: str, kind: str):
    palette(page, query)
    page.locator(f"[data-item=win-{kind}]").wait_for()
    page.locator(f"[data-item=win-{kind}]").click()
    page.get_by_test_id(f"window-{kind}").wait_for()
    page.wait_for_function("!document.querySelector('[data-testid=palette]')")


def minimized(page, kind: str) -> bool:
    return page.evaluate(f"{UI}.windows.find(w => w.kind === '{kind}').minimized === true")


def test_minimize_then_restore_from_the_manager(session):
    page = session()
    start_at_main(page)
    open_win(page, "vmmap", "vmmap")
    open_win(page, "breakpoints", "breakpoints")
    page.get_by_test_id("window-breakpoints").get_by_test_id("win-minimize").click()
    page.wait_for_function(f"{UI}.windows.find(w => w.kind === 'breakpoints').minimized")
    page.wait_for_function("getComputedStyle(document.querySelector('[data-testid=window-breakpoints]')).visibility === 'hidden'")
    assert page.locator("[data-testid=wm-button] .mindot").count() == 1
    page.wait_for_function(f"{FOCUSED_KIND} === 'vmmap'")  # focus moved to the visible one
    # Alt+0 opens the manager; arrows select; Enter restores and focuses.
    page.keyboard.press("Alt+0")
    page.get_by_test_id("window-manager").wait_for()
    page.wait_for_timeout(250)
    page.screenshot(path=f"{SHOTS}/wm-manager.png")
    rows = page.locator(".wm-row")
    assert rows.count() == 2 and "minimized" in rows.nth(1).inner_text()
    page.keyboard.press("ArrowDown")
    page.wait_for_function(f"{UI}.wm.sel === 1")
    page.keyboard.press("Enter")
    page.wait_for_function(f"!{UI}.wm.open && {FOCUSED_KIND} === 'breakpoints'")
    assert not minimized(page, "breakpoints")
    page.wait_for_function("getComputedStyle(document.querySelector('[data-testid=window-breakpoints]')).visibility !== 'hidden'")
    # Alt+M minimizes the focused window; Alt+2 brings it back.
    page.keyboard.press("Alt+m")
    page.wait_for_function(f"{UI}.windows.find(w => w.kind === 'breakpoints').minimized")
    page.keyboard.press("Alt+2")
    page.wait_for_function(f"!{UI}.windows.find(w => w.kind === 'breakpoints').minimized && {FOCUSED_KIND} === 'breakpoints'")


def test_ctrl_backquote_switches_like_alt_tab(session):
    page = session()
    start_at_main(page)
    open_win(page, "vmmap", "vmmap")
    open_win(page, "breakpoints", "breakpoints")
    open_win(page, "backtrace", "backtrace")  # focused; most recent before it: breakpoints
    page.keyboard.down("Control")
    page.keyboard.press("`")
    page.get_by_test_id("window-manager").wait_for()
    assert page.evaluate(f"{UI}.windows[{UI}.wm.sel].kind") == "breakpoints"
    page.keyboard.press("`")  # move on while Ctrl is held
    sel_kind = page.evaluate(f"{UI}.windows[{UI}.wm.sel].kind")
    page.keyboard.up("Control")  # release: switch
    page.wait_for_function(f"!{UI}.wm.open && {FOCUSED_KIND} === '{sel_kind}'")
    assert sel_kind == "backtrace"  # list order wraps: breakpoints → backtrace


def test_manager_keys_minimize_close_tile(session):
    page = session()
    start_at_main(page)
    for q, k in (("vmmap", "vmmap"), ("breakpoints", "breakpoints"), ("backtrace", "backtrace")):
        open_win(page, q, k)
    page.get_by_test_id("wm-button").click()
    page.get_by_test_id("window-manager").wait_for()
    page.keyboard.press("Home")
    page.keyboard.press("m")  # minimize vmmap, manager stays open
    page.wait_for_function(f"{UI}.windows[0].minimized && {UI}.wm.open")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("w")  # close breakpoints
    page.wait_for_function(f"{UI}.windows.length === 2 && !{UI}.windows.some(w => w.kind === 'breakpoints')")
    page.keyboard.press("t")  # tile the visible windows (only backtrace)
    page.wait_for_function(f"!{UI}.wm.open")
    page.wait_for_timeout(400)
    bt = page.get_by_test_id("window-backtrace").bounding_box()
    assert bt["width"] > 1000 and bt["height"] > 600  # one visible window fills the dock area
    page.get_by_test_id("wm-button").click()
    page.keyboard.press("a")  # minimize all
    page.wait_for_function(f"{UI}.windows.every(w => w.minimized)")
    page.keyboard.press("a")  # restore all
    page.wait_for_function(f"{UI}.windows.every(w => !w.minimized)")
    page.keyboard.press("Escape")
    page.wait_for_function(f"!{UI}.wm.open")


def test_windows_come_back_after_a_reload(session):
    page = session()
    start_at_main(page)
    open_win(page, "vmmap", "vmmap")
    open_win(page, "breakpoints", "breakpoints")
    page.keyboard.press("Alt+m")  # breakpoints minimized
    page.wait_for_function(f"{UI}.windows.find(w => w.kind === 'breakpoints').minimized")
    page.reload()
    page.wait_for_function(f"{APP}.bridgeUp && document.querySelector('[data-console]').innerText.includes('pwndbg>')")
    assert page.evaluate(f"{UI}.windows.map(w => w.kind + ':' + !!w.minimized).join(',')") == "vmmap:false,breakpoints:true"
    page.get_by_test_id("window-vmmap").wait_for()
