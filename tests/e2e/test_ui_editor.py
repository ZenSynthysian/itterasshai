"""The exploit-script editor: CodeMirror with completions / signatures / hover / lint from the
live GDB session, snippets, and line numbers that stay aligned when scrolled to the bottom."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import palette
from tests.e2e.test_ui_m3 import APP, SHOTS, session  # noqa: F401

CODE = "window.__itt.xp.get().code"


def open_editor(page, text: str = ""):
    page.wait_for_function(f"{APP}.bridgeUp")
    palette(page, "exploit script")
    page.locator("[data-item=win-script]").wait_for()
    page.keyboard.press("Enter")
    ed = page.get_by_test_id("script-editor")
    ed.wait_for()
    ed.click()
    page.keyboard.press("Control+a")
    page.keyboard.press("Delete")
    if text:
        page.keyboard.insert_text(text)
    return ed


def test_live_completion_signature_lint_and_hover(session):
    page = session("calls")
    open_editor(page)
    page.keyboard.type("senda")
    item = page.locator(".cm-tooltip-autocomplete li", has_text="sendafter").first
    item.wait_for(timeout=10000)
    assert "delim, data" in page.locator(".cm-tooltip-autocomplete").inner_text()  # the live signature
    page.keyboard.press("Tab")
    page.wait_for_function(f"{CODE}.startsWith('sendafter')")
    # Signature help inside the call, with the current parameter in bold.
    page.keyboard.type('(b"> ", ')
    sig = page.locator(".cm-sig")
    sig.wait_for(timeout=10000)
    # Fully on screen (it used to be clipped by the window). CodeMirror parks a new tooltip at
    # y = -10000 for a frame before measuring, so wait for it to be placed.
    page.wait_for_function("(() => { const r = document.querySelector('.cm-sig').getBoundingClientRect(); return r.top >= 0 && r.height > 10; })()")
    assert "sendafter(delim, data" in sig.inner_text() and sig.locator("b").inner_text() == "data"
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/editor-signature.png")
    page.keyboard.type('b"1")\nprint(laek)\n')
    page.keyboard.press("Escape")
    # pyflakes: a typo is flagged; pwnio's names are not.
    page.locator(".cm-lintRange-error").first.wait_for(timeout=10000)
    assert page.locator(".cm-lintRange-error").count() == 1
    # Hover docs from the live namespace.
    page.locator(".cm-content .cm-line").first.locator("text=sendafter").hover()
    page.locator(".cm-hover").wait_for(timeout=10000)
    assert "sendafter(delim, data" in page.locator(".cm-hover").inner_text()


def test_attribute_completion_on_live_values(session):
    page = session("calls")
    open_editor(page, 'x = b"abc"\n')  # jedi infers x's type from the code (and from the session once run)
    page.keyboard.type("x.lj")
    page.locator(".cm-tooltip-autocomplete li", has_text="ljust").first.wait_for(timeout=10000)


def test_snippets_by_typing_and_from_the_menu(session):
    page = session("calls")
    open_editor(page)
    page.keyboard.type("leak_u64")
    page.locator(".cm-tooltip-autocomplete li", has_text="leak_u64_line").first.wait_for(timeout=10000)
    page.keyboard.press("Tab")
    page.wait_for_function(f"{CODE}.includes('u64(recvline()[:8].ljust(8, b\"\\\\0\"))')")
    page.keyboard.type("canary_lo")  # the first field (`leak`) is selected: typing renames it everywhere
    page.wait_for_function(f"{CODE}.startsWith('canary_lo = u64') && {CODE}.includes('print(hex(canary_lo))')")
    assert "leak" not in page.evaluate(CODE)
    page.get_by_test_id("script-snippets").click()
    page.locator("[data-snippet=leak_libc_7f]").click()
    page.wait_for_function(f"{CODE}.includes('recvuntil(b\"\\\\x7f\")[-6:]')")
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/editor-snippets.png")


def test_line_numbers_stay_aligned_at_the_bottom(session):
    """Regression: with a horizontal scrollbar, scrolling to the end shifted the numbers by the
    scrollbar's height. Now the numbers are CodeMirror's own gutter, in the same scroller."""
    page = session("calls")
    long_line = "x = " + "1 + " * 120 + "1"
    open_editor(page, "\n".join([f"a{i} = {i}" for i in range(80)] + [long_line, "last = 1"]))
    page.evaluate("document.querySelector('.cm-scroller').scrollTop = 1e6")
    page.wait_for_timeout(300)
    gap = page.evaluate("""(() => {
        const nums = [...document.querySelectorAll('.cm-lineNumbers .cm-gutterElement')].filter(e => e.textContent === '82');
        const lines = [...document.querySelectorAll('.cm-content .cm-line')].filter(e => e.textContent === 'last = 1');
        return nums.length && lines.length ? Math.abs(nums[0].getBoundingClientRect().top - lines[0].getBoundingClientRect().top) : -1;
    })()""")
    assert 0 <= gap < 1, gap
