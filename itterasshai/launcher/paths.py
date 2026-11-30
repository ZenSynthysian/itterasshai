"""Where things are: the checkout (editable install), the built UI, and the launcher's own
site-packages (offered to GDB's Python for modules it lacks)."""

from __future__ import annotations

import os
import site
import sysconfig

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BOOT = os.path.join(ROOT, "itterasshai", "bridge", "boot.py")


def ui_dist() -> str | None:
    d = os.path.join(ROOT, "ui", "dist")
    return d if os.path.isfile(os.path.join(d, "index.html")) else None


def site_dirs() -> list[str]:
    """This interpreter's package directories (a uv tool venv has websockets, jedi, pyflakes).
    GDB's Python appends them *after* its own, so its own packages always win."""
    out: list[str] = []
    for p in (sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib"), *getattr(site, "getsitepackages", lambda: [])()):
        if p and os.path.isdir(p) and p not in out:
            out.append(p)
    return out
