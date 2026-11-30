"""Decompiler window in the browser: follows pc, marks the line, links to Disassembly."""

from __future__ import annotations

import shutil

import pytest

from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401

pytestmark = pytest.mark.skipif(not (shutil.which("r2") or shutil.which("radare2")), reason="radare2 not installed")


def test_decompiler_follows_pc(session):
    page = session("calls")
    sid = start_at_main(page)
    palette(page, "decompiler")
    page.locator("[data-item=win-decomp]").click()
    code = page.get_by_test_id("decomp-code")
    code.wait_for(timeout=30000)
    assert "main" in page.get_by_test_id("decomp").inner_text()
    cur = page.locator("[data-testid=decomp-code] .dl.cur")
    cur.wait_for()
    console(page, "break calls.c:22")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    stopped(page, sid)
    page.wait_for_function("document.querySelector('[data-testid=decomp-code] .dl.cur')?.innerText.includes('strcpy')", timeout=30000)
    addr = page.locator("[data-testid=decomp-code] .dl.cur .linkbtn").inner_text()
    page.locator("[data-testid=decomp-code] .dl.cur .linkbtn").click()
    page.wait_for_function(f"{UI}.disasmFocus && {UI}.disasmFocus.addr.endsWith('{addr}')")
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/decompiler.png")


def test_long_addresses_fit_their_column(session):
    """libc's 12-digit addresses used to spill over the code (fixed-width column)."""
    page = session("calls")
    start_at_main(page)
    palette(page, "decompiler")
    page.locator("[data-item=win-decomp]").click()
    page.get_by_test_id("decomp-func").fill("puts")
    page.get_by_test_id("decomp-func").press("Enter")
    page.wait_for_function("document.querySelector('[data-testid=decomp]')?.innerText.includes('libc')", timeout=30000)
    page.get_by_test_id("decomp-code").wait_for()
    over = page.evaluate("""[...document.querySelectorAll('[data-testid=decomp-code] .dl')].filter(d => {
        const a = d.querySelector('.dl-addr'), t = d.querySelector('.dl-text');
        return a.scrollWidth > a.clientWidth + 1 || (a.textContent && a.getBoundingClientRect().right > t.getBoundingClientRect().left + 1);
    }).length""")
    assert over == 0
    shown = page.evaluate("[...document.querySelectorAll('[data-testid=decomp-code] .dl-addr')].map(a => a.textContent).filter(Boolean)")
    assert shown and all(len(a) >= 12 for a in shown)  # libc addresses, in full
    assert all(a != b for a, b in zip(shown, shown[1:]))  # no run of the same address (warnings + signature)
