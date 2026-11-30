"""Settings window: theme, motion, disassembly defaults, layout reset, and forgetting what's
remembered for this binary."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import console
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main  # noqa: F401


def test_settings_window(session):
    page = session("calls")
    start_at_main(page)
    console(page, "break vuln")
    page.wait_for_function("Object.keys(localStorage).some(k => k.startsWith('itt.bps:'))", timeout=10000)
    page.get_by_test_id("settings-button").click()
    st = page.get_by_test_id("settings")
    st.wait_for()
    # Theme swatches show each theme's own colours, and switch the theme.
    colours = page.evaluate("[...document.querySelectorAll('.swatch .sw')].map(sw => [...sw.children].map(e => getComputedStyle(e).backgroundColor).join())")
    assert len(set(colours)) == len(colours) == 4 and 'rgba(0, 0, 0, 0)' not in ''.join(colours), colours
    page.locator("[data-theme-swatch=sakura]").click()
    page.wait_for_function("document.documentElement.dataset.theme === 'sakura'")
    # Motion off wins over the system preference.
    page.get_by_test_id("set-motion").get_by_role("radio", name="off").click()
    page.wait_for_function("document.documentElement.classList.contains('motion-off')")
    assert page.evaluate("JSON.parse(localStorage.getItem('itt.ui')).motion") == "off"
    # Disassembly defaults.
    page.get_by_test_id("set-disasm").get_by_role("radio", name="lines around pc").click()
    page.get_by_test_id("set-lines").fill("31")
    page.wait_for_function(f"{UI}.disasmMode === 'near' && {UI}.disasmLines === 31")
    page.screenshot(path=f"{SHOTS}/settings.png")
    # Remembered for this binary: breakpoints are listed and can be forgotten.
    rem = page.get_by_test_id("set-remembered")
    assert "Breakpoints" in rem.inner_text() and "nothing saved" in rem.inner_text()
    page.get_by_role("button", name="Forget Breakpoints").click()
    page.wait_for_function("!Object.keys(localStorage).some(k => k.startsWith('itt.bps:'))")
    # Reset layout closes other windows and restores panel sizes.
    page.keyboard.press("Control+k")
    page.keyboard.type("heap map")
    page.locator("[data-item=win-heapmap]").click()
    page.get_by_test_id("window-heapmap").wait_for()
    page.evaluate(f"window.__itt.ui.set({{sizes: {{...{UI}.sizes, left: 500}}}})")
    page.evaluate("window.__itt.ui.set({focusedWindow: null})")
    page.locator("[data-testid=window-settings]").evaluate("el => el.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true}))")  # bring it to the front
    page.get_by_test_id("set-reset-layout").click()
    page.wait_for_function(f"{UI}.sizes.left === 330 && !{UI}.windows.some(w => w.kind === 'heapmap')")
    assert page.get_by_test_id("settings").is_visible()
