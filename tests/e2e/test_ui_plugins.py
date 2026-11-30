"""M4 in the browser: the linked-list plugin (chain + tree graphs, change flashes), the Plugins
window (status, broken plugin card, create from template), pinned commands."""

from __future__ import annotations

import os
import shutil

import pytest

from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401

USER = os.environ["ITTERASSHAI_USER_PLUGINS"]


@pytest.fixture(autouse=True)
def clean_user_dir():
    def wipe():
        for f in os.listdir(USER):
            p = os.path.join(USER, f)
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    wipe()
    yield
    wipe()


def at_checkpoint(page) -> int:
    sid = start_at_main(page)
    console(page, "break checkpoint")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"({APP}.slices.disasm?.insns[{APP}.slices.disasm.current]?.sym || '').startsWith('checkpoint')", timeout=30000)
    return page.evaluate(f"{APP}.stopId")


def set_head(page, expr: str):
    inp = page.locator("[data-testid=plugin-linked_list] input[data-param=head]")
    inp.fill(expr)
    inp.press("Enter")


def test_linked_list_graph_chain_tree_and_changes(session):
    page = session("lists")
    sid = at_checkpoint(page)
    palette(page, "linked list")
    page.locator("[data-item=plug-linked_list]").wait_for()
    page.keyboard.press("Enter")
    win = page.get_by_test_id("plugin-linked_list")
    win.wait_for()
    set_head(page, "head")
    page.wait_for_function("document.querySelectorAll('[data-testid=plugin-linked_list] .gnode').length === 5")
    assert page.locator("[data-testid=plugin-linked_list] .graph-edges path.edge").count() == 4
    ys = page.evaluate("[...document.querySelectorAll('[data-testid=plugin-linked_list] .gnode')].map(n => Math.round(n.getBoundingClientRect().top))")
    xs = page.evaluate("[...document.querySelectorAll('[data-testid=plugin-linked_list] .gnode')].map(n => Math.round(n.getBoundingClientRect().left))")
    assert xs[1] > xs[0]  # a chain runs left to right
    page.wait_for_timeout(500)
    page.screenshot(path=f"{SHOTS}/plugin-linked-list.png")
    # Next stop: head->next->val changes and flashes.
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    stopped(page, sid)
    page.wait_for_function("document.querySelectorAll('[data-testid=plugin-linked_list] .gfield.flash').length === 1", timeout=15000)
    # A tree lays out in layers.
    set_head(page, "root")
    page.wait_for_function("document.querySelectorAll('[data-testid=plugin-linked_list] .gnode').length === 6")
    page.wait_for_timeout(600)
    tops = page.evaluate("[...new Set([...document.querySelectorAll('[data-testid=plugin-linked_list] .gnode')].map(n => Math.round(n.getBoundingClientRect().top)))].length")
    assert tops == 3, tops  # depth 0, 1, 2
    page.screenshot(path=f"{SHOTS}/plugin-tree.png")
    # The input survives reopening (saved per view).
    page.keyboard.press("Alt+w")
    palette(page, "linked list")
    page.locator("[data-item=plug-linked_list]").wait_for()
    page.keyboard.press("Enter")
    assert page.locator("[data-testid=plugin-linked_list] input[data-param=head]").input_value() == "root"


def test_plugins_window_errors_and_template(session):
    with open(os.path.join(USER, "broken.py"), "w") as f:
        f.write("def broken(:\n")
    page = session("lists")
    at_checkpoint(page)
    palette(page, "plugins")
    page.locator("[data-item=win-plugins]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("plugins").wait_for()
    page.locator("[data-plugin=broken] [data-testid=plugin-load-error]").wait_for()
    assert "SyntaxError" in page.locator("[data-plugin=broken]").inner_text()
    page.get_by_label("New plugin name").fill("stack_code")
    page.get_by_role("button", name="Create from template").click()
    page.locator("[data-plugin=stack_code]").wait_for(timeout=10000)
    page.locator("[data-plugin=stack_code] button", has_text="open").click()
    page.get_by_test_id("plugin-stack_code").wait_for()
    page.wait_for_function("document.querySelectorAll('[data-testid=plugin-stack_code] [data-testid=plugin-table] tbody tr').length === 8")
    assert os.path.exists(os.path.join(USER, "stack_code.py"))
    # Fixing the broken plugin on disk reloads it by itself.
    with open(os.path.join(USER, "broken.py"), "w") as f:
        f.write("'''fixed'''\n")
    page.wait_for_function("!document.querySelector('[data-plugin=broken] [data-testid=plugin-load-error]')", timeout=10000)


def test_pin_a_command_as_a_window(session):
    page = session("lists")
    sid = at_checkpoint(page)
    palette(page, "> vmmap")
    page.locator("[data-item=cmd-pin]").wait_for()
    page.keyboard.press("Shift+Enter")
    w = page.get_by_test_id("command-window")
    w.wait_for()
    page.wait_for_function("document.querySelector('[data-testid=command-window] pre')?.textContent.includes('lists')")
    palette(page, "> ni")
    page.locator("[data-item=cmd-pin]").wait_for()
    page.keyboard.press("Shift+Enter")
    page.wait_for_function("[...document.querySelectorAll('[data-testid=command-window] .err')].some(e => e.textContent.includes('moves the program'))")


def test_stripped_binary_gets_a_message_and_clickable_head_suggestions(session):
    page = session("lists_stripped")
    start_at_main(page)  # stripped: F5 stops in the binary (hop to main)
    console(page, "break puts")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"({APP}.slices.disasm?.insns[{APP}.slices.disasm.current]?.sym || '').startsWith('puts')", timeout=30000)
    palette(page, "linked list")
    page.locator("[data-item=plug-linked_list]").wait_for()
    page.keyboard.press("Enter")
    set_head(page, "head")
    page.get_by_test_id("plugin-suggest").wait_for()
    assert "no symbols (stripped)" in page.get_by_test_id("plugin-linked_list").inner_text()
    assert page.get_by_test_id("plugin-error").count() == 0  # a message, not a traceback
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/plugin-stripped-suggest.png")
    chips = page.locator("[data-testid=plugin-suggest] .chip")
    for i in range(chips.count()):
        chips.nth(i).click()
        page.wait_for_timeout(600)
        if page.locator("[data-testid=plugin-linked_list] .gnode").count() == 5:
            break
    assert page.locator("[data-testid=plugin-linked_list] .gnode").count() == 5
    assert page.locator("[data-testid=plugin-linked_list] input[data-param=head]").input_value().startswith("*(long*)0x")


def test_tcache_list_and_heap_addresses_agree(session):
    """The confusion this fixes: Heap shows chunk addresses, the program (and the list viewer)
    user pointers; and freed chunks' next pointers are safe-linked (mangled)."""
    page = session("tcache")
    at_checkpoint(page)
    page.get_by_role("tab", name="Heap").click()
    page.get_by_test_id("heap-mem").click()  # user pointers, like pages[]
    page.wait_for_function("document.querySelector('[data-testid=heap]')?.textContent.includes('user ptr')")
    heap_addrs = page.evaluate("[...document.querySelectorAll('[data-testid=heap] .row .ptr')].map(e => e.textContent)")
    palette(page, "linked list")
    page.locator("[data-item=plug-linked_list]").wait_for()
    page.keyboard.press("Enter")
    set_head(page, "*(long*)&pages[2]")
    page.wait_for_function("document.querySelectorAll('[data-testid=plugin-linked_list] .gnode').length === 3")
    ids = page.evaluate("[...document.querySelectorAll('[data-testid=plugin-linked_list] .gnode')].map(n => n.dataset.node)")
    assert ids == heap_addrs[:3], (ids, heap_addrs)  # same chunks, same addresses, same order
    assert "safe-linking" in page.get_by_test_id("plugin-linked_list").inner_text()
    page.wait_for_timeout(400)
    page.screenshot(path=f"{SHOTS}/plugin-tcache-safelinking.png")


def test_the_documented_smallest_plugin_works(session):
    """M6 acceptance: the example in docs/plugins.md, copied verbatim, shows up and works."""
    import re
    doc = open(os.path.join(os.path.dirname(__file__), "..", "..", "docs", "plugins.md")).read()
    code = re.search(r"## The smallest plugin\s+```python\n(.*?)```", doc, re.S).group(1)
    path = os.path.join(USER, "regs_hex.py")
    with open(path, "w") as f:
        f.write(code)
    try:
        page = session("calls")
        page.keyboard.press("F5")
        page.wait_for_function(f"{APP}.state === 'stopped'", timeout=30000)
        palette(page, "registers hex")  # what the doc says to type
        page.locator("[data-item=plug-regs_hex]").wait_for()
        page.keyboard.press("Enter")
        w = page.get_by_test_id("plugin-regs_hex")
        w.wait_for()
        page.wait_for_function("document.querySelector('[data-testid=plugin-regs_hex]')?.innerText.includes('rip')", timeout=15000)
        assert "0x" in w.inner_text()
    finally:
        os.unlink(path)
