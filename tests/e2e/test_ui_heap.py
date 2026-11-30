"""Heap map (chunks, unmangled free lists, problems, history), the safe-linking calculator, and
breakpoints remembered per binary across sessions."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import console, palette
from tests.e2e.test_ui_m3 import APP, SHOTS, Launcher, _free_port, session, start_at_main, stopped  # noqa: F401


def to_step(page, n: int) -> None:
    """heapfun stops in step() four times: allocated, freed a+b, malloc took b, poisoned c."""
    sid = page.evaluate(f"{APP}.stopId")
    for _ in range(n):
        page.locator("[data-panel=disasm] .phead").click()
        page.keyboard.press("F5")
        sid = stopped(page, sid)


def test_heap_map_free_lists_problems_history(session):
    page = session("heapfun")
    start_at_main(page)
    console(page, "break step")
    palette(page, "heap map")
    page.locator("[data-item=win-heapmap]").click()
    hm = page.get_by_test_id("heapmap")
    to_step(page, 2)  # a and b freed: tcache b → a
    page.locator("[data-chunk='0x405000'][data-status=tcache]").wait_for(timeout=15000)
    b = page.locator("[data-chunk='0x405030']")
    assert "tcache" in b.inner_text() and "0x405415 →" in b.inner_text() and "0x405010" in b.inner_text()  # unmangled
    assert page.locator(".hm-arrow").count() == 1
    assert "free" in page.get_by_test_id("heapmap-history").inner_text()
    to_step(page, 2)  # c freed with a poisoned (misaligned) next
    page.get_by_test_id("heapmap-problems").wait_for(timeout=15000)
    probs = page.get_by_test_id("heapmap-problems").inner_text()
    assert "misaligned next" in probs and "0x405018" in probs and "broken chain" in probs
    assert "bad" in page.locator("[data-chunk='0x405060']").get_attribute("class")
    assert "lost 0x405000" in page.get_by_test_id("heapmap-history").inner_text()  # not a malloc
    page.get_by_test_id("heapmap-mem").click()  # user pointers: what the program holds
    page.wait_for_function("document.querySelector(\"[data-chunk='0x405060'] .hm-addr\").textContent === '0x405070'")
    page.wait_for_timeout(300)
    page.screenshot(path=f"{SHOTS}/heapmap.png")


def test_safe_linking_calculator(session):
    page = session("heapfun")
    start_at_main(page)
    console(page, "break step")
    palette(page, "heap map")
    page.locator("[data-item=win-heapmap]").click()
    to_step(page, 1)
    page.get_by_test_id("heapmap-calc-toggle").click()
    page.get_by_test_id("slc-leak").fill("0x4056a5")
    page.get_by_test_id("slc-pos").fill("0x4052d0")
    assert "0x4052a0" in page.get_by_test_id("slc-real").inner_text() and "aligned" in page.get_by_test_id("slc-real").inner_text()
    page.get_by_test_id("slc-target").fill("0x404040")
    assert "0x404445" in page.get_by_test_id("slc-mangled").inner_text()  # 0x404040 ^ 0x405
    page.get_by_test_id("slc-leak").fill("0x405")
    assert "0x405000" in page.get_by_test_id("slc-base").inner_text()


def test_breakpoints_come_back_in_a_new_session(tmp_path, browser):
    port = _free_port()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    launchers = []
    try:
        first = Launcher(tmp_path, "calls", port=port)
        launchers.append(first)
        page = ctx.new_page()
        page.goto(first.info["url"])
        page.wait_for_function(f"{APP}.bridgeUp && document.querySelector('[data-console]').innerText.includes('pwndbg>')", timeout=30000)
        start_at_main(page)
        console(page, "break vuln")
        addr = page.evaluate(f"{APP}.slices.disasm.insns[{APP}.slices.disasm.current + 2].addr")
        console(page, f"break *{addr}")  # an address: saved as *main+N
        page.wait_for_function(f"{APP}.breakpoints.filter(b => !b.temporary).length === 2")
        n = page.evaluate(f"{APP}.breakpoints.find(b => b.location === 'vuln').number")
        console(page, f"disable {n}")
        page.wait_for_function(f"{APP}.breakpoints.find(b => b.location === 'vuln').enabled === false")
        page.wait_for_timeout(800)  # the save is debounced
        saved = page.evaluate("JSON.parse(Object.entries(localStorage).find(([k]) => k.startsWith('itt.bps:'))[1])")
        assert saved[0]["location"] == "vuln" and saved[0]["enabled"] is False, saved
        assert saved[1]["location"].startswith("*main+") and saved[1]["enabled"], saved
        page.close()
        first.close()

        second = Launcher(tmp_path, "calls", port=port)
        launchers.append(second)
        page = ctx.new_page()
        page.goto(second.info["url"])
        page.wait_for_function(f"{APP}.bridgeUp", timeout=30000)
        bps = page.evaluate(f"{APP}.breakpoints")
        assert [(b["location"], b["enabled"]) for b in bps] == [("vuln", False), (saved[1]["location"], True)], bps
        page.get_by_text("Restored 2 breakpoints").wait_for()
        # A reload (same GDB) after deleting them doesn't bring them back.
        console(page, "delete")
        page.wait_for_function(f"{APP}.breakpoints.length === 0")
        page.wait_for_timeout(800)
        page.reload()
        page.wait_for_function(f"{APP}.bridgeUp", timeout=30000)
        page.wait_for_timeout(500)
        assert page.evaluate(f"{APP}.breakpoints.length") == 0
        page.close()
        second.close()
    finally:
        ctx.close()
        for L in launchers:  # also when an assertion failed midway
            L.close()
