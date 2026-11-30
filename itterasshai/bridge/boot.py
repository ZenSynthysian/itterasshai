# Loaded by GDB:  pwndbg -x itterasshai/bridge/boot.py ./binary
#
# During development this puts the repo on sys.path, so no install is needed.
# An installed copy (uv) is used when this file isn't inside a checkout.
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_repo = os.path.dirname(os.path.dirname(_here))
if os.path.isfile(os.path.join(_repo, "pyproject.toml")) and _repo not in sys.path:
    sys.path.insert(0, _repo)

# The launcher's own site-packages, *after* GDB's: modules GDB's Python lacks (websockets, jedi,
# pyflakes) are found there; anything GDB's Python already has wins.
for _p in os.environ.get("ITTERASSHAI_SITE", "").split(os.pathsep):
    if _p and os.path.isdir(_p) and _p not in sys.path:
        sys.path.append(_p)

from itterasshai.bridge import runtime  # noqa: E402

runtime.start()
