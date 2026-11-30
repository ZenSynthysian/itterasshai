"""Variables of other functions (Backtrace click, picker, Ctrl+K vars <fn>) and where each
variable is used (lines, access, click → Disassembly)."""

from __future__ import annotations

import os

import pytest

from tests.e2e.test_ui_feedback1 import RET2WIN, console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401


def at_add(page):
    start_at_main(page)
    console(page, "break add")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"({APP}.slices.disasm?.insns[{APP}.slices.disasm.current]?.sym || '').startsWith('add')", timeout=20000)


def test_caller_frame_from_backtrace_and_any_function(session):
    page = session("calls")
    at_add(page)
    page.locator("[data-panel=backtrace] .btrow", has_text="#1").first.click()  # frame #1: main
    page.get_by_test_id("vars").wait_for()
    page.wait_for_function("document.querySelector('[data-testid=vars-kind]')?.textContent.includes('frame #1')")
    assert page.locator("[data-testid=frame-table] tr[data-var=argc]").count() == 1
    # Another function, not running: its static layout.
    page.get_by_test_id("vars-target").select_option("func")
    page.get_by_test_id("vars-func").fill("vuln")
    page.get_by_test_id("vars-func").press("Enter")
    page.wait_for_function("document.querySelector('[data-testid=vars-kind]')?.textContent.includes('static')")
    row = page.locator("[data-testid=frame-table] tr[data-var=buf]")
    assert "rbp-0x30" in row.inner_text() and "0x38" in row.inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/vars-static.png")


def test_uses_lines_and_jump_to_disassembly(session):
    page = session("calls")
    at_add(page)
    palette(page, "vars")
    page.locator("[data-item=win-vars]").wait_for()
    page.keyboard.press("Enter")
    page.locator("[data-testid=frame-table] tr[data-var=sum]").wait_for()
    page.locator("[data-uses=sum]").click()
    uses = page.get_by_test_id("var-uses")
    uses.wait_for()
    text = uses.inner_text()
    assert "line 13" in text and "int sum = a + b;" in text and "write" in text and "line 15" in text
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/vars-uses.png")
    target = uses.locator(".use").nth(2).get_attribute("data-use")
    uses.locator(".use").nth(2).click()  # → Disassembly, scrolled to it and flashed
    page.wait_for_function(f"document.querySelector('[data-panel=disasm] .row[data-addr=\"{target}\"]')?.classList.contains('focus-flash')")


def test_vars_command_on_a_function_not_reached_yet(session):
    if not os.path.exists(RET2WIN):
        pytest.skip("ropemporium ret2win sample not present")
    page = session(RET2WIN)
    start_at_main(page)
    palette(page, "vars pwnme")
    page.locator("[data-item=vars-func]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("overflow-hint").wait_for(timeout=15000)
    assert "offset 40" in page.get_by_test_id("overflow-hint").inner_text()
    assert "static" in page.get_by_test_id("vars-kind").inner_text()
