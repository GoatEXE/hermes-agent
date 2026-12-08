"""Real Bash startup regression; no simulated Windows APIs."""
import os
import shlex

import pytest


def test_discovery_does_not_inherit_ambient_startup(monkeypatch, tmp_path):
    from pm import shell as shells
    from main import discover_bash

    shell = shells.bash()
    if shell is None:
        pytest.skip("Bash is required for the discovery regression")
    marker = tmp_path / "startup-ran"
    startup = tmp_path / "startup.sh"
    marker_path = str(marker).replace("\\", "/")
    startup.write_text(f": > {shlex.quote(marker_path)}\n", encoding="utf-8")
    original = dict(os.environ)
    clean = {key: original[key] for key in ("SystemRoot", "WINDIR", "PATH")
             if key in original}
    clean.update({"HOME": str(tmp_path), "USERPROFILE": str(tmp_path),
                  "HERMES_HOME": str(tmp_path / "home"),
                  "HERMES_RUNTIME_DIR": str(tmp_path / "runtime")})
    calls = []

    def actual_startup_probe():
        assert set(os.environ) == set(clean)
        assert all(os.environ.get(key) == value for key, value in clean.items())
        calls.append(True)
        return shell if shells._bash_starts(shell) else None

    try:
        os.environ.update(BASH_ENV=str(startup), ENV=str(startup), AMBIENT_SETTING="present")
        assert shells._bash_starts(shell)
        assert marker.exists(), "The uncontrolled probe must demonstrate the startup-file effect"
        marker.unlink()
        monkeypatch.setattr(shells, "bash", actual_startup_probe)
        assert discover_bash(clean) == shell
        assert calls == [True]
        assert not marker.exists()
    finally:
        # The harness intentionally replaces its own environment before starting
        # threads; the test restores its subprocess environment for later tests.
        os.environ.clear()
        os.environ.update(original)
