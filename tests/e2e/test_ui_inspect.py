"""Array & struct viewer in the browser: Ctrl+K inspect, expand pointers, live change flash,
your own C types on a stripped binary, and ⊕ from the Variables window."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401


def at_puts(page) -> int:
    start_at_main(page)
    console(page, "break puts")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"({APP}.slices.disasm?.insns[{APP}.slices.disasm.current]?.sym || '').startsWith('puts')", timeout=20000)
    return page.evaluate(f"{APP}.stopId")


def test_inspect_struct_expand_and_live_change(session):
    page = session("lists")
    sid = at_puts(page)
    palette(page, "inspect head")
    page.locator("[data-item=inspect]").wait_for()
    page.keyboard.press("Enter")
    tree = page.get_by_test_id("inspect-tree")
    tree.wait_for()
    page.locator("tr[data-path='*/val']").wait_for()  # the pointer's target opened by itself
    assert "+0x8" in page.locator("tr[data-path='*/next']").inner_text()
    page.locator("tr[data-path='*/next'] .caret").click()  # follow next
    page.locator("tr[data-path='*/next/*/val']").wait_for()
    assert "20" in page.locator("tr[data-path='*/next/*/val']").inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/inspect-tree.png")
    # Next stop: head->next->val = 999 → that row updates and flashes.
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    stopped(page, sid)
    page.wait_for_function("document.querySelector(\"tr[data-path='*/next/*/val']\")?.textContent.includes('999')", timeout=15000)
    assert "flash" in page.locator("tr[data-path='*/next/*/val']").get_attribute("class")


def test_your_types_on_a_stripped_binary(session):
    page = session("lists_stripped")
    at_puts(page)
    palette(page, "inspect *(long*)0x404030")
    page.locator("[data-item=inspect]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("inspect").wait_for()
    page.get_by_test_id("inspect-types-toggle").click()
    src = page.get_by_test_id("types-source")
    src.fill("struct node { long val; struct node *next; char tag[8]; };\n")
    src.press("Control+Enter")
    page.locator("[data-testid=types-editor] .chip", has_text="struct node").click()  # view as struct node
    page.locator("tr[data-path='tag']").wait_for(timeout=15000)
    assert '"n1"' in page.locator("tr[data-path='tag']").inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/inspect-user-types.png")
    # Errors point at the line.
    src.fill("struct broken { int x }\n")
    src.press("Control+Enter")
    page.get_by_test_id("types-errors").wait_for()
    assert "line 1" in page.get_by_test_id("types-errors").inner_text()


def test_inspect_from_the_variables_window(session):
    page = session("calls")
    start_at_main(page)
    console(page, "break calls.c:22")  # inside vuln: buf and p are live
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"({APP}.slices.disasm?.insns[{APP}.slices.disasm.current]?.sym || '').startsWith('vuln')", timeout=20000)
    palette(page, "vars")
    page.locator("[data-item=win-vars]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_role("button", name="Inspect p").click()
    page.get_by_test_id("window-inspect").wait_for()
    page.locator("[data-testid=window-inspect] tr[data-path='x']").wait_for()
    assert "1" in page.locator("[data-testid=window-inspect] tr[data-path='x']").inner_text()
