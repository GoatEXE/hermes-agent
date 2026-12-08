"""Real non-Windows CLI refusals, not native Windows acceptance evidence."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.skipif(sys.platform == "win32", reason="Non-Windows refusal contract")
@pytest.mark.parametrize("policy", (None, "exact-export", "fixture-creation"))
def test_cli_reports_selected_policy_without_executing_native_work(tmp_path, policy):
    work = tmp_path / "work"
    command = [sys.executable, str(Path(__file__).with_name("main.py")),
               "--case", "root", "--work", str(work)]
    if policy is not None:
        command += ["--startup-policy", policy]
    environment = dict(os.environ, HERMES_HOME=str(tmp_path / "home"),
                       HERMES_RUNTIME_DIR=str(tmp_path / "runtime"))
    result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 2
    assert json.loads(result.stdout) == {
        "status": "not_executed", "category": "native_windows_required",
        "startup_policy": policy or "exact-export"}
    assert not work.exists()


def test_cli_refuses_unlisted_policy_before_creating_work(tmp_path):
    work = tmp_path / "work"
    environment = dict(os.environ, HERMES_HOME=str(tmp_path / "home"),
                       HERMES_RUNTIME_DIR=str(tmp_path / "runtime"))
    result = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("main.py")),
         "--case", "root", "--work", str(work), "--startup-policy", "unlisted"],
        env=environment, capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 2
    assert "invalid choice" in result.stderr
    assert not work.exists()
