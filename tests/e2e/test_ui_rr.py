"""rr in the browser on ret2win: record driven by the script, replay, reverse into libc."""

from __future__ import annotations

import os

import pytest

from tests.e2e.test_ui_exploit import EXPLOIT, set_script
from tests.e2e.test_ui_feedback1 import RET2WIN, console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401
from tests.integration.test_bridge_rr import why

pytestmark = [pytest.mark.skipif(why is not None, reason=why or ""),
              pytest.mark.skipif(not os.path.exists(RET2WIN), reason="ropemporium ret2win sample not present")]
SYM = f"(() => {{ const d = {APP}.slices.disasm; return d && d.current !== null ? d.insns[d.current].sym || '' : ''; }})()"


def test_rr_record_replay_and_step_back_into_libc(session):
    page = session(RET2WIN)
    page.wait_for_function(f"{APP}.bridgeUp")
    palette(page, "exploit script")
    page.keyboard.press("Enter")
    set_script(page, EXPLOIT)
    palette(page, "rr")
    page.locator("[data-item=win-rr]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("rr").wait_for()
    page.get_by_test_id("rr-record-script").click()
    page.wait_for_function("window.__itt && document.querySelector('[data-testid=rr-chip]')?.textContent.includes('Replay')", timeout=60000)
    page.get_by_test_id("rr-replay").click()
    page.wait_for_function("document.querySelector('[data-testid=rr-chip]')?.textContent.includes('REPLAY')", timeout=30000)
    page.wait_for_function(f"{APP}.state === 'stopped' && {APP}.slices.disasm", timeout=30000)
    sid = page.evaluate(f"{APP}.stopId")
    console(page, "break *0x400749")
    page.locator("[data-panel=disasm] .phead").click()
    page.keyboard.press("F5")
    page.wait_for_function(f"{SYM} === 'pwnme+97'", timeout=60000)
    sid = page.evaluate(f"{APP}.stopId")
    page.keyboard.press("Control+Shift+F10")  # reverse-stepi: back into libc's read
    sid = stopped(page, sid, timeout=60000)
    page.wait_for_function(f"{SYM}.startsWith('read')", timeout=20000)
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/rr-reverse-into-libc.png")
    page.keyboard.press("Control+Shift+F7")  # reverse-finish: back to the call
    page.wait_for_function(f"{SYM} === 'pwnme+92'", timeout=60000)
    # ⇧F5: back to the start of the recording.
    page.keyboard.press("Shift+F5")
    page.wait_for_function(f"{APP}.state === 'stopped' && !{SYM}.startsWith('pwnme')", timeout=60000)
    # End the replay.
    page.locator("[data-testid=rr-end]").click()
    page.wait_for_function("!document.querySelector('[data-testid=rr-chip]') || !document.querySelector('[data-testid=rr-chip]').textContent.includes('REPLAY')", timeout=30000)
