"""Payload checker, ROP chain view and remote runs, in the browser."""

from __future__ import annotations

from tests.e2e.test_ui_exploit import set_script
from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, session, start_at_main  # noqa: F401


def script_window(page):
    palette(page, "exploit script")
    page.locator("[data-item=win-script]").click()
    page.get_by_test_id("script-editor").wait_for()


def test_payload_cut_is_shown_on_the_send_line(session):
    page = session("pwnme")
    start_at_main(page)
    script_window(page)
    set_script(page, 'sendlineafter(b"name: ", b"AB\\nCD" + p64(0x401196))\nrecvuntil(b"payload:")\n')
    page.keyboard.press("Control+Enter")
    notes = page.get_by_test_id("payload-notes")
    notes.wait_for(timeout=30000)
    row = notes.locator(".pn-row[data-kind=cut]").first
    row.wait_for()
    assert "line 1" in row.inner_text() and "fgets" in row.inner_text() and "0x0a" in row.inner_text()
    page.wait_for_selector(".cm-lintRange-warning", timeout=10000)  # and in the editor, on the send
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/payload-check.png")


def test_rop_chain_window_and_stack_labels(session):
    page = session("pwnme")
    start_at_main(page)
    console(page, "break *vuln+47")
    shell, puts, main = (page.evaluate(f"(async () => (await window.__itt.bridge.call('addr.resolve', {{expr: \"{e}\"}})).addr)()")
                         for e in ("&shell", "'puts@plt'", "main"))
    script_window(page)
    set_script(page, 'sendlineafter(b"name: ", b"me")\nsendlineafter(b"word: ", b"w")\nrecvuntil(b"payload:")\n'
                     f'send(b"A"*40 + p64(0x4011aa) + p64({shell}) + p64(0x4011fd) + p64({puts}) + p64({main}))\n')
    page.keyboard.press("Control+Enter")
    page.get_by_test_id("rop-chip").wait_for(timeout=30000)
    assert page.locator("[data-testid=rop-note]").filter(has_text="pop rdi; ret").count() == 1
    page.get_by_test_id("rop-chip").click()
    rop = page.get_by_test_id("rop")
    rop.wait_for()
    text = rop.inner_text()
    assert "pop rdi; ret" in text and "puts@plt" in text and '"/bin/sh"' in text and "stack alignment" in text
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("Shift+F10")  # stepi: into the first gadget
    page.wait_for_function("document.querySelector('[data-testid=rop] [data-state=now]')?.innerText.includes('pop rdi')", timeout=15000)
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/rop-chain.png")


def test_run_against_the_binary_without_debugger_then_type(session):
    page = session("pwnme")
    start_at_main(page)
    script_window(page)
    set_script(page, 'sendlineafter(b"name: ", b"me")\nprint("asked:", recvuntil(b"word: "))\n')
    page.get_by_test_id("script-remote").click()
    page.get_by_test_id("remote-process").click()
    page.get_by_test_id("remote-run").click()
    out = page.get_by_test_id("remote-out")
    page.wait_for_function("document.querySelector('[data-testid=remote-out]').innerText.includes(\"asked: b'word: '\")", timeout=20000)
    assert "no debugger" in page.get_by_test_id("remote").inner_text()
    page.wait_for_function("document.querySelectorAll('.cm-status-gutter .st-ok').length === 2", timeout=10000)
    page.get_by_test_id("remote-input").fill("typed")
    page.get_by_test_id("remote-input").press("Enter")
    page.wait_for_function("document.querySelector('[data-testid=remote-out]').innerText.includes('payload:')", timeout=10000)
    assert "typed" in out.inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/remote-run.png")
    page.get_by_test_id("remote-stop").click()
