"""Seccomp viewer in the browser."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, session, start_at_main, stopped  # noqa: F401


def test_seccomp_window(session):
    page = session("sandbox")
    sid = start_at_main(page)
    console(page, "break step")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    stopped(page, sid)
    page.get_by_text("Seccomp filter installed").wait_for(timeout=10000)
    palette(page, "seccomp")
    page.locator("[data-item=win-seccomp]").click()
    f = page.get_by_test_id("seccomp-filter")
    f.wait_for(timeout=20000)
    assert "KILL_PROCESS" in f.locator("tr[data-syscall=execve]").inner_text()
    assert "depends on the arguments" in f.locator("tr[data-syscall=mprotect]").inner_text()
    assert "ORW" in f.inner_text()
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/seccomp.png")
