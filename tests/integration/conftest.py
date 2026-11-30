import json
import os
import tempfile

# Tests never touch your real plugin folder (~/.config/itterasshai/plugins): plugins.new and the
# user-plugin tests write here instead. GDB inherits this from the test process.
os.environ.setdefault("ITTERASSHAI_USER_PLUGINS", tempfile.mkdtemp(prefix="itt-test-user-plugins-"))
os.environ.setdefault("ITTERASSHAI_DEBUG_DUMP", "1")  # SIGUSR1 → Python stacks, for GdbPty.diagnose()
import shutil
import subprocess
import time

import pytest

from .gdb_pty import BOOT, FIXTURES, GdbPty, RpcClient

pytestmark = pytest.mark.integration


def pytest_collection_modifyitems(items):
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="session", autouse=True)
def fixtures_built():
    if shutil.which("pwndbg") is None:
        pytest.skip("pwndbg is not installed")
    subprocess.run(["make", "-s", "-C", FIXTURES], check=True, capture_output=True)


class Bridge:
    """pwndbg + bridge on a pty, plus helpers to connect UI-like clients."""

    def __init__(self, binary: str, info_path: str):
        self.gdb = GdbPty(binary, "-x", BOOT, env={"ITTERASSHAI_INFO_FILE": info_path})
        end = time.monotonic() + 10
        while not os.path.exists(info_path):
            if time.monotonic() > end:
                raise RuntimeError("bridge did not start:\n" + self.gdb.startup[-2000:])
            time.sleep(0.05)
        self.info = json.load(open(info_path))
        self.clients: list[RpcClient] = []

    def url(self, token: str | None = None) -> str:
        return f"{self.info['url']}?token={self.info['token'] if token is None else token}"

    def client(self, **kw) -> RpcClient:
        c = RpcClient(self.url(), **kw)
        self.clients.append(c)
        return c

    def close(self) -> None:
        for c in self.clients:
            c.close()
        self.gdb.close()


@pytest.fixture
def bridge(tmp_path):
    made: list[Bridge] = []

    def start(binary: str = "overflow") -> Bridge:
        b = Bridge(binary, str(tmp_path / f"info-{len(made)}.json"))
        made.append(b)
        return b

    yield start
    for b in made:
        b.close()
