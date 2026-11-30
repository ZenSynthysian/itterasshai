"""The control-flow graph in the browser: Space toggles it in Disassembly, it follows pc, shows
which way a conditional jump will go, works full-screen and as a window, and is interactive."""

from __future__ import annotations

from tests.e2e.test_ui_feedback1 import palette
from tests.e2e.test_ui_m3 import APP, SHOTS, UI, session, start_at_main, stopped  # noqa: F401


def graph_on(page):
    page.locator("[data-panel=disasm] .phead").click()
    page.get_by_test_id("disasm-body").focus()
    page.keyboard.press(" ")
    page.get_by_test_id("cfg").wait_for()
    page.wait_for_function("document.querySelectorAll('[data-panel=disasm] .cfg-block').length >= 12")


def test_graph_follows_pc_and_shows_the_branch_taken(session):
    page = session("lists")
    sid = start_at_main(page)
    graph_on(page)
    assert page.evaluate(f"{UI}.disasmMode") == "graph"
    assert page.locator("[data-panel=disasm] .cfg-edge.back").count() == 3  # main's loops
    # The pc row sits in the highlighted block.
    pc = page.evaluate(f"{APP}.pc")
    page.wait_for_function(f"document.querySelector('.cfg-block.cur .cfg-row.pc')?.dataset.addr === '{pc}'")
    # Step to the first conditional jump: the bar says which way, the edge is emphasised.
    for _ in range(12):
        if page.get_by_test_id("cfg-prediction").count():
            break
        page.keyboard.press("F10")
        sid = stopped(page, sid)
        page.wait_for_timeout(120)
    pred = page.get_by_test_id("cfg-prediction").inner_text()
    assert "will jump" in pred or "falls through" in pred
    assert page.locator(".cfg-edge.taken").count() == 1 and page.locator(".cfg-edge.untaken").count() == 1
    # Following it: one more step lands in the block that edge points to.
    edge = page.locator(".cfg-edge.taken").get_attribute("data-edge")
    target = edge.split(">")[1].split(":")[0]
    page.keyboard.press("F10")
    sid = stopped(page, sid)
    page.wait_for_function(f"document.querySelector('.cfg-block.cur')?.dataset.block === '{target}'")
    # Space goes back to the listing.
    page.get_by_test_id("disasm-body").focus()
    page.keyboard.press(" ")
    page.wait_for_function(f"{UI}.disasmMode === 'function'")


def test_graph_fullscreen_window_breakpoint_and_call(session):
    page = session("lists")
    start_at_main(page)
    graph_on(page)
    page.keyboard.press("Alt+z")
    page.wait_for_timeout(600)
    page.get_by_test_id("cfg").focus()
    page.keyboard.press("0")  # fit
    page.wait_for_timeout(500)
    top_block = page.evaluate("Math.min(...[...document.querySelectorAll('[data-panel=disasm] .cfg-block')].map(b => b.getBoundingClientRect().top))")
    bar = page.evaluate("document.querySelector('[data-panel=disasm] .cfg-bar').getBoundingClientRect().bottom")
    assert top_block >= bar - 1, (top_block, bar)  # fit keeps blocks below the toolbar
    page.screenshot(path=f"{SHOTS}/cfg-fit.png")
    # Double-click a row: breakpoint.
    row = page.locator("[data-panel=disasm] .cfg-row").nth(3)
    addr = row.get_attribute("data-addr")
    row.dblclick()
    page.wait_for_function(f"{APP}.breakpoints.some(b => b.addrs.includes('{addr}'))")
    page.keyboard.press("Escape")  # leave zoom
    # Click a call to a function of the binary: its graph.
    page.locator("[data-panel=disasm] .cfg-row .ptr", has_text="insert").first.click()
    page.wait_for_function("document.querySelector('[data-panel=disasm] .cfg-bar')?.textContent.startsWith('insert')", timeout=15000)
    # The Graph window from Ctrl+K.
    palette(page, "graph")
    page.locator("[data-item=win-cfg]").wait_for()
    page.keyboard.press("Enter")
    page.get_by_test_id("window-cfg").wait_for()
    page.wait_for_function("document.querySelectorAll('[data-testid=window-cfg] .cfg-block').length >= 12")


def test_view_survives_switching_to_the_listing_and_back(session):
    """Regression: pan/zoom reset whenever you went graph → fn → graph."""
    page = session("lists")
    start_at_main(page)
    graph_on(page)
    cfg = page.get_by_test_id("cfg")
    cfg.focus()
    page.keyboard.press("-")
    page.keyboard.press("-")
    page.wait_for_timeout(500)  # the zoom animates
    box = cfg.bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] - 40)
    page.mouse.down()
    page.mouse.move(box["x"] + box["width"] / 2 - 90, box["y"] + box["height"] - 140, steps=6)
    page.mouse.up()
    before = page.evaluate("document.querySelector('[data-panel=disasm] .cfg-canvas').style.transform")
    page.get_by_test_id("disasm-body").focus()
    page.keyboard.press(" ")  # → listing
    page.wait_for_function("!document.querySelector('[data-testid=cfg]')")
    page.get_by_test_id("disasm-body").focus()
    page.keyboard.press(" ")  # → graph again
    page.get_by_test_id("cfg").wait_for()
    page.wait_for_function("document.querySelectorAll('[data-panel=disasm] .cfg-block').length >= 12")
    page.wait_for_timeout(300)
    after = page.evaluate("document.querySelector('[data-panel=disasm] .cfg-canvas').style.transform")
    assert after == before, (before, after)
    assert "scale(1)" not in after  # it really was zoomed out


def test_ctrl_scroll_zooms_the_graph_not_the_page(session):
    """Regression: Ctrl+scroll also zoomed the whole browser page (React's wheel handler is passive
    and can't cancel it)."""
    page = session("lists")
    start_at_main(page)
    graph_on(page)
    res = page.evaluate("""(() => {
        const el = document.querySelector('[data-testid=cfg]');
        const r = el.getBoundingClientRect();
        const scale = () => Number((document.querySelector('[data-panel=disasm] .cfg-canvas').style.transform.match(/scale\\(([\\d.]+)\\)/) || [0, 1])[1]);
        const k0 = scale();
        const zoom = new WheelEvent('wheel', { deltaY: -240, ctrlKey: true, cancelable: true, bubbles: true, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2 });
        el.dispatchEvent(zoom);
        const pan = new WheelEvent('wheel', { deltaY: 120, cancelable: true, bubbles: true, clientX: r.left + 50, clientY: r.top + 80 });
        el.dispatchEvent(pan);
        return { zoomCancelled: zoom.defaultPrevented, panCancelled: pan.defaultPrevented, k0, k1: scale() };
    })()""")
    assert res["zoomCancelled"] and res["panCancelled"], res  # the browser neither zooms nor scrolls the page
    assert res["k1"] > res["k0"], res  # the graph zoomed in
    page.keyboard.down("Control")  # and with a real wheel: the page zoom stays at 100%
    page.mouse.move(700, 400)
    page.mouse.wheel(0, -300)
    page.keyboard.up("Control")
    assert page.evaluate("window.visualViewport.scale") == 1
