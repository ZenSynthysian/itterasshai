"""Notes, the session's own timeline, and the writeup."""

from __future__ import annotations

import os

from tests.e2e.test_ui_exploit import set_script
from tests.e2e.test_ui_feedback1 import palette
from tests.e2e.test_ui_m3 import APP, SHOTS, session, start_at_main  # noqa: F401


def test_timeline_and_writeup(session, tmp_path):
    page = session("pwnme")
    start_at_main(page)
    palette(page, "exploit script")
    page.locator("[data-item=win-script]").click()
    set_script(page, 'sendlineafter(b"name: ", b"me")\nsendlineafter(b"word: ", b"w")\nrecvuntil(b"payload:")\nsend(cyclic(120))\n')
    page.keyboard.press("Control+Enter")
    page.wait_for_function(f"{APP}.state === 'stopped' && {APP}.slices.crash", timeout=30000)
    palette(page, "notes")
    page.locator("[data-item=win-notes]").click()
    tl = page.get_by_test_id("notes-timeline")
    tl.locator("li[data-kind=crash]").wait_for(timeout=10000)
    assert "cyclic offset 40" in tl.locator("li[data-kind=crash]").inner_text()
    tl.locator("li[data-kind=script]").wait_for()
    page.get_by_test_id("notes-text").fill("read() into a 32-byte buffer: ret2win-style overflow at offset 40.")
    page.get_by_test_id("writeup-build").click()
    wu = page.get_by_test_id("writeup")
    wu.wait_for()
    text = wu.inner_text()
    for part in ("# pwnme", "NX on", "## Notes", "offset 40", "## How it went", "cyclic offset 40", "## Solver", "from pwn import"):
        assert part in text, part
    out = tmp_path / "writeup.md"
    page.get_by_label("Writeup path").fill(str(out))
    page.get_by_test_id("writeup-save").click()
    page.wait_for_function("document.body.innerText.includes('Saved')", timeout=10000)
    assert os.path.exists(out) and "## Solver" in out.read_text()
    page.screenshot(path=f"{SHOTS}/notes-writeup.png")
