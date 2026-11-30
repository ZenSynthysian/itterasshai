"""Format string kit, one_gadget and libc identification, in the browser."""

from __future__ import annotations

from tests.e2e.test_ui_exploit import set_script
from tests.e2e.test_ui_feedback1 import palette
from tests.e2e.test_ui_m3 import APP, SHOTS, session, start_at_main  # noqa: F401


def resolve(page, expr: str) -> str:
    return page.evaluate(f"(async () => (await window.__itt.bridge.call('addr.resolve', {{expr: {expr!r}}})).addr)()")


def test_format_string_kit(session):
    page = session("fmt")
    start_at_main(page)
    palette(page, "format string")
    page.locator("[data-item=win-fmt]").click()
    sites = page.get_by_test_id("fmt-sites")
    sites.wait_for(timeout=20000)
    bad = sites.locator("tr[data-format=stack]")
    assert bad.count() == 1 and sites.locator("tr[data-format=const]").count() == 2
    bad.get_by_role("button", name="break here").click()
    page.wait_for_function(f"{APP}.breakpoints.some(b => !b.temporary)")
    palette(page, "exploit script")
    page.locator("[data-item=win-script]").click()
    set_script(page, 'sendlineafter(b"say: ", b"AAAAAAAA")\n')
    page.keyboard.press("Control+Enter")
    page.get_by_test_id("window-fmt").click(position={"x": 200, "y": 12})  # back to the Format string window
    page.get_by_test_id("fmt-input-at").wait_for(timeout=30000)
    assert page.get_by_test_id("fmt-input-at").inner_text() == "your input: %8$p"
    assert page.locator("[data-testid=fmt-at] tr.k-canary").count() >= 1  # (a copy in each protected frame)
    page.get_by_test_id("fmtw-addr-0").fill("&target")
    page.get_by_test_id("fmtw-val-0").fill("0x1337")
    page.get_by_test_id("fmtw-build").click()
    out = page.get_by_test_id("fmtw-out")
    out.wait_for()
    assert "%" in out.inner_text() and "bytes" in out.inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/fmt-kit.png")


def test_one_gadget_and_which_libc(session):
    page = session("calls")
    start_at_main(page)
    palette(page, "binary")
    page.keyboard.press("Enter")
    page.get_by_test_id("binary").wait_for()
    page.get_by_role("tab", name="one_gadget").click()
    page.wait_for_selector("[data-testid=onegadget], [data-testid=og-error]", timeout=60000)
    page.get_by_role("tab", name="Which libc?").click()
    page.get_by_test_id("id-leak-0").fill(resolve(page, "&puts"))
    page.get_by_test_id("id-leak-1").fill(resolve(page, "&printf"))
    page.get_by_test_id("id-local").click()
    res = page.get_by_test_id("id-results")
    res.wait_for(timeout=30000)
    base = page.evaluate("(async () => (await window.__itt.bridge.call('libc.info')).base)()")
    assert "1 match" in res.inner_text() and base in res.inner_text()
    page.screenshot(path=f"{SHOTS}/which-libc.png")
