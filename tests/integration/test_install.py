"""Install robustness: GDB's Python finds modules it lacks in the launcher's own packages (after
its own), `doctor` reports the setup, and a missing UI build is a clear error."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_gdb_python_falls_back_to_launcher_packages(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "itt_only_here.py").write_text("WHERE = 'launcher'\n")
    (site / "json.py").write_text("raise RuntimeError('must not shadow GDB own modules')\n")
    boot_paths = (
        "python\nimport os, sys\n"
        # boot.py's path logic, run as boot.py runs it (exec of its first statements up to the runtime import)
        f"src = open({os.path.join(ROOT, 'itterasshai/bridge/boot.py')!r}).read().split('from itterasshai.bridge import runtime')[0]\n"
        "exec(src, {'__file__': " + repr(os.path.join(ROOT, "itterasshai/bridge/boot.py")) + "})\n"
        "import itt_only_here, json\nprint('RESULT', itt_only_here.WHERE, json.__file__.startswith(sys.base_prefix))\nend"
    )
    r = subprocess.run(["gdb", "-q", "-nx", "-batch", "-ex", boot_paths], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, ITTERASSHAI_SITE=str(site)), stdin=subprocess.DEVNULL)
    assert "RESULT launcher True" in r.stdout, r.stdout + r.stderr


def test_doctor_reports_the_setup():
    r = subprocess.run([sys.executable, "-m", "itterasshai", "doctor", "--port", "1"], capture_output=True, text=True, timeout=120,
                       cwd=ROOT, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stdout + r.stderr
    for what in ("pwndbg loads in GDB", "websockets in GDB's Python", "UI built", "All required pieces are in place"):
        assert what in r.stdout, r.stdout


def test_missing_ui_build_is_a_clear_error(tmp_path, monkeypatch):
    sys.path.insert(0, ROOT)
    from itterasshai.launcher import __main__ as launcher, paths

    monkeypatch.setattr(paths, "ui_dist", lambda: None)
    assert launcher.main(["--no-open", "--gdb", "true", "/bin/true"]) == 2
