"""Recon in the browser on ret2win: checksec chips, Binary window (GOT, libc calculator),
Gadgets (search, keyboard, → script), Watch (add, update on step, palette)."""

from __future__ import annotations

import os

import pytest

from tests.e2e.test_ui_feedback1 import RET2WIN, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401

pytestmark = pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")


def open_win(page, query: str, kind: str):
    palette(page, query)
    page.locator(f"[data-item=win-{kind}]").wait_for()
    page.locator(f"[data-item=win-{kind}]").click()
    page.get_by_test_id(f"window-{kind}").wait_for()


def test_checksec_chips_and_binary_window(session):
    page = session(RET2WIN)
    chips = page.get_by_test_id("checksec")
    chips.wait_for()
    text = chips.inner_text()
    assert "NX ✓" in text and "PIE ✗" in text and "Canary ✗" in text and "Partial RELRO" in text, text
    start_at_main(page)
    chips.click()
    page.get_by_test_id("window-binary").wait_for()
    page.get_by_test_id("prot").wait_for()
    assert "GOT is writable" in page.get_by_test_id("prot").inner_text()
    page.get_by_role("tab", name="GOT").click()
    page.locator("[data-got=puts]").wait_for()
    assert "resolved" in page.locator("[data-got=puts]").inner_text() or "lazy" in page.locator("[data-got=puts]").inner_text()
    assert "rw" in page.locator("[data-got=read]").inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/recon-got.png")


def test_libc_calculator_from_a_leak(session):
    page = session(RET2WIN)
    start_at_main(page)
    open_win(page, "binary", "binary")
    page.get_by_role("tab", name="Libc", exact=True).click()
    page.get_by_test_id("libc").wait_for()
    page.locator("tr[data-sym=puts]").wait_for()
    # Leak = the running puts (as an expression); the computed base must match the running libc.
    page.get_by_test_id("libc-leak").fill("&puts")
    page.get_by_test_id("libc-sym").fill("puts")
    out = page.get_by_test_id("libc-base")
    out.wait_for()
    page.wait_for_function("document.querySelector('[data-testid=libc-base]').textContent.includes('matches the running libc')")
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/recon-libc.png")
    # Wrong symbol for the leak → not page-aligned warning.
    page.get_by_test_id("libc-sym").fill("printf")
    page.wait_for_function("document.querySelector('[data-testid=libc-base]').textContent.includes('not page-aligned')")
    page.get_by_test_id("libc-sym").fill("puts")
    page.wait_for_function("document.querySelector('[data-testid=libc-base]').textContent.includes('matches')")
    # A leak printed with %ld (decimal) is read as decimal, not hex.
    puts_abs = page.locator("tr[data-sym=puts] td").nth(2).inner_text().strip()
    page.get_by_test_id("libc-leak").fill(str(int(puts_abs, 16)))
    page.wait_for_function("document.querySelector('[data-testid=libc-base]')?.textContent.includes('matches the running libc')")
    out.get_by_role("button", name="→ script").click()
    page.get_by_test_id("script").wait_for()
    code = page.evaluate("window.__itt.xp.get().code")
    assert "libc_base = leak - 0x" in code and "system = libc_base + 0x" in code and "binsh = libc_base + 0x" in code


def test_gadget_search_keyboard_and_script(session):
    page = session(RET2WIN)
    start_at_main(page)
    open_win(page, "gadgets", "gadgets")
    q = page.get_by_test_id("gadget-query")
    q.fill("pop rdi")
    page.locator("[data-gadget='pop rdi ; ret']").wait_for()
    assert "0x4007e3" in page.locator("[data-gadget='pop rdi ; ret']").inner_text()
    q.focus()
    page.keyboard.press("Control+Enter")
    page.get_by_test_id("script").wait_for()
    assert "pop_rdi = 0x4007e3  # pop rdi ; ret" in page.evaluate("window.__itt.xp.get().code")
    # libc as the search target: addresses are rebased on the running libc.
    page.get_by_test_id("window-gadgets").locator("select").select_option(index=1)
    q.fill("pop rsi ; ret")
    page.wait_for_function("document.querySelector(\"[data-gadget='pop rsi ; ret']\")?.textContent.includes('0x7ff')", timeout=60000)
    page.screenshot(path=f"{SHOTS}/recon-gadgets.png")
    # Into the script it goes relative to libc_base (portable to the remote), defined once from this run.
    q.focus()
    page.keyboard.press("Control+Enter")
    page.wait_for_function("window.__itt.xp.get().code.includes('pop_rsi = libc_base + 0x')")
    code = page.evaluate("window.__itt.xp.get().code")
    assert code.count("libc_base = 0x7ff") == 1, code


def test_watch_window_updates_on_each_stop(session):
    page = session("calls")
    sid = start_at_main(page)
    palette(page, "watch counter")
    page.locator("[data-item=watch-add]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("watch").wait_for()
    row = page.locator("[data-watch=counter]")
    row.wait_for()
    page.wait_for_function("document.querySelector('[data-watch=counter]').textContent.includes('0x7')")
    page.get_by_test_id("watch-add").fill("rsp")
    page.keyboard.press("Enter")
    page.locator("[data-watch=rsp]").wait_for()
    page.wait_for_function("document.querySelector('[data-watch=rsp]').textContent.includes('0x7ff')")
    # counter += sum in add(): step until it changes, and it flashes.
    page.locator("[data-panel=disasm] .phead").click()
    for _ in range(6):
        page.keyboard.press("F7")
        sid = stopped(page, sid)
        page.wait_for_timeout(150)
        if "0xc" in page.locator("[data-watch=counter]").inner_text():
            break
    assert "0xc" in page.locator("[data-watch=counter]").inner_text()  # 7 + (2+3)
    page.screenshot(path=f"{SHOTS}/recon-watch.png")
