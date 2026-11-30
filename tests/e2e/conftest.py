"""End-to-end: real launcher + pwndbg + the built UI in a headless browser (Python Playwright).

ITT_BROWSER=chromium (default, uses the system Chromium) or firefox (Playwright's Gecko build;
the user's default browser, Zen, is Firefox-based). `make e2e` runs both when available.
"""

import os
import tempfile

# Tests never touch your real plugin folder (~/.config/itterasshai/plugins): plugins.new and the
# user-plugin tests write here instead. GDB inherits this from the test process.
os.environ.setdefault("ITTERASSHAI_USER_PLUGINS", tempfile.mkdtemp(prefix="itt-test-user-plugins-"))
import shutil

import pytest

from tests.integration.gdb_pty import ROOT

UI_DIST = os.path.join(ROOT, "ui", "dist", "index.html")
# Lets a test dump GDB's Python stacks when it looks hung (see test_ui_m3.dump_gdb).
os.environ.setdefault("ITTERASSHAI_DEBUG_DUMP", "1")
CHROMIUM = shutil.which("chromium") or shutil.which("google-chrome") or shutil.which("chromium-browser")


@pytest.fixture(scope="session")
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    if not os.path.exists(UI_DIST):
        pytest.skip("UI not built: run `make ui`")
    engine = os.environ.get("ITT_BROWSER", "chromium")
    with pw.sync_playwright() as p:
        if engine == "firefox":
            try:
                b = p.firefox.launch(headless=True)
            except Exception as e:  # noqa: BLE001
                pytest.skip(f"Playwright Firefox not installed (python3 -m playwright install firefox): {e}")
        else:
            if CHROMIUM is None:
                pytest.skip("no system Chromium found")
            b = p.chromium.launch(executable_path=CHROMIUM, headless=True)
        yield b
        b.close()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Expose each phase's report on the item (rep_call), so fixtures can dump diagnostics on failure."""
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)
