"""Installer supervision contracts; synthetic tests are not native installation proof."""
from itertools import pairwise
import subprocess
import time
from types import SimpleNamespace

import pytest

from scripts.fork_release import smoke


@pytest.mark.parametrize(("diagnostic_seconds", "startup_seconds"), [
    (0, 7), (10, 7), (10, 25), (10, 65),
])
def test_installer_timeout_observes_live_process_then_fails(
    tmp_path, monkeypatch, diagnostic_seconds, startup_seconds, request,
):
    # Runs before monkeypatch.undo, like asyncio's fixture teardown on Windows.
    def consume_process_clock():
        assert isinstance(time.monotonic(), float)

    request.addfinalizer(consume_process_clock)
    events = []
    now = SimpleNamespace(seconds=0)

    class Installer:
        pid = 123
        returncode = None

        def wait(self, timeout=None):
            events.append(("wait", timeout, now.seconds))
            if self.returncode is None:
                assert timeout is not None
                now.seconds += timeout
                raise subprocess.TimeoutExpired("synthetic", timeout)
            return self.returncode

        def poll(self):
            return self.returncode

        def kill(self):
            events.append(("kill",))
            self.returncode = -1

    installer = Installer()

    def launch(*args, **kwargs):
        # Root startup is inside the budget, not a new grace period.
        now.seconds += startup_seconds
        return installer

    monkeypatch.setattr(smoke, "time", SimpleNamespace(monotonic=lambda: now.seconds))
    monkeypatch.setattr(smoke.subprocess, "Popen", launch)

    def observe(pid, env, work):
        assert installer.returncode is None
        events.append(("observe", now.seconds))
        now.seconds += diagnostic_seconds
        # Even a populated payload is not installation proof while root is alive.
        return {"installed": {"files": 29349, "bytes": 5612293641}, "writeBytes": 14212896327}

    monkeypatch.setattr(smoke, "installer_diagnostics", observe)
    with pytest.raises(subprocess.TimeoutExpired) as error:
        smoke.run_nsis(r"C:\preview.exe", r"C:\install", {}, tmp_path)
    budget = smoke.NSIS_INSTALL_TIMEOUT_SECONDS
    assert error.value.timeout == budget
    assert budget <= now.seconds <= budget + diagnostic_seconds
    assert events[-2:] == [("kill",), ("wait", 10, now.seconds)]
    waits = [event for event in events[:-2] if event[0] == "wait"]
    assert waits[0] == ("wait", max(0, 30 - startup_seconds), startup_seconds)
    for _, timeout, at in waits[1:]:
        assert timeout == min(30 - at % 30, budget - at)
    observations = [event[1] for event in events if event[0] == "observe"]
    first = max(30, startup_seconds)
    assert observations == [first, *range((first // 30 + 1) * 30, budget + 1, 30)]
    log = (tmp_path / "native-smoke.log").read_text()
    assert "still-running" in log and "timed-out" in log
    assert "exited-zero" not in log


@pytest.mark.parametrize("diagnostic_seconds", [0, 10])
def test_large_installer_can_exit_zero_after_active_copy_past_five_minutes(
    tmp_path, monkeypatch, diagnostic_seconds,
):
    now = SimpleNamespace(seconds=0)
    observations = []

    class Installer:
        pid = 123
        returncode = None

        def wait(self, timeout=None):
            if self.returncode is not None:
                return self.returncode
            assert timeout is not None
            if now.seconds + timeout >= 600:
                now.seconds = 600
                self.returncode = 0
                return 0
            now.seconds += timeout
            raise subprocess.TimeoutExpired("synthetic", timeout)

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = -1

    def observe(*args):
        observations.append(now.seconds)
        now.seconds += diagnostic_seconds
        return {"installed": {"files": 29349, "bytes": 5612293641},
                "writeBytes": 14212896327}

    monkeypatch.setattr(smoke, "time", SimpleNamespace(monotonic=lambda: now.seconds))
    monkeypatch.setattr(smoke.subprocess, "Popen", lambda *args, **kwargs: Installer())
    monkeypatch.setattr(smoke, "installer_diagnostics", observe)
    smoke.run_nsis(r"C:\preview.exe", r"C:\install", {}, tmp_path)
    assert observations == list(range(30, 600, 30))
    assert any(at > 300 for at in observations)
    assert all(right - left <= 30 for left, right in pairwise(observations))
    assert "exited-zero" in (tmp_path / "native-smoke.log").read_text()


def test_installer_nonzero_exit_is_not_installation_success(tmp_path, monkeypatch):
    class Installer:
        pid = 123

        def wait(self, timeout=None):
            return 2

        def poll(self):
            return 2

    monkeypatch.setattr(smoke.subprocess, "Popen", lambda *args, **kwargs: Installer())
    with pytest.raises(subprocess.CalledProcessError) as error:
        smoke.run_nsis(r"C:\preview.exe", r"C:\install", {}, tmp_path)
    assert error.value.returncode == 2


def test_installer_zero_exit_finishes_without_diagnostic_probe(tmp_path, monkeypatch):
    class Installer:
        pid = 123

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(smoke.subprocess, "Popen", lambda *args, **kwargs: Installer())
    smoke.run_nsis(r"C:\preview.exe", r"C:\install", {}, tmp_path)
    assert "exited-zero" in (tmp_path / "native-smoke.log").read_text()


def test_installer_supervisor_preserves_nsis_raw_command_contract(tmp_path, monkeypatch):
    launches = []

    class Installer:
        pid = 123

        def wait(self, timeout=None):
            return 0

    def launch(command, **kwargs):
        launches.append((command, kwargs))
        return Installer()

    monkeypatch.setattr(smoke.subprocess, "Popen", launch)
    smoke.run_nsis(r"C:\downloads\Preview & Setup.exe", r"C:\smoke root\install", {}, tmp_path,
                   artifact_size=1234)
    command, options = launches[0]
    assert command == '"C:\\downloads\\Preview & Setup.exe" /S /D=C:\\smoke root\\install'
    assert not options.get("shell", False)
    log = (tmp_path / "native-smoke.log").read_text()
    assert '"artifactBytes": 1234' in log
    assert f'"installTimeoutSeconds": {smoke.NSIS_INSTALL_TIMEOUT_SECONDS}' in log


def test_progress_scan_returns_only_aggregate_sizes(tmp_path):
    (tmp_path / "private-name").mkdir()
    (tmp_path / "private-name/payload").write_bytes(b"abc")
    (tmp_path / "another").write_bytes(b"12345")
    assert smoke.installer_tree_usage(tmp_path) == {"files": 2, "bytes": 8, "truncated": False}


@pytest.mark.parametrize("error", [
    subprocess.TimeoutExpired("sensitive-command", 10),
    subprocess.CalledProcessError(1, "sensitive-command", stderr="private-error-text"),
])
def test_diagnostic_failure_is_bounded_and_does_not_leak_errors(tmp_path, monkeypatch, error):
    def run(command, **kwargs):
        assert kwargs["timeout"] == 10
        assert kwargs["stdin"] == subprocess.DEVNULL
        raise error

    monkeypatch.setattr(smoke.subprocess, "run", run)
    assert smoke.installer_diagnostics(123, {}, tmp_path) == {"diagnostics": "unavailable"}


@pytest.mark.platforms("windows")
def test_native_windows_snapshot_has_progress_and_no_paths(tmp_path):
    import json
    import os

    install = tmp_path / "install"
    install.mkdir()
    (install / "payload").write_bytes(b"abc")
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    (temporary / "archive").write_bytes(b"12345")
    result = smoke.installer_snapshot(os.getpid(), install)
    assert result["installed"] == {"files": 1, "bytes": 3, "truncated": False}
    assert result["temporary"] == {"files": 1, "bytes": 5, "truncated": False}
    assert result["processes"]["installer"] == 1
    assert result["cpuSeconds"] >= 0
    assert result["readBytes"] >= 0 and result["writeBytes"] >= 0
    assert result["workVolumeFreeBytes"] > 0
    assert result["observedStage"] == "installed-files-present"
    assert set(result["windows"]) == {"total", "visible", "titled"}
    assert str(tmp_path) not in json.dumps(result)


@pytest.mark.platforms("windows")
def test_native_windows_bounded_diagnostic_child(tmp_path):
    import os

    (tmp_path / "install").mkdir()
    result = smoke.installer_diagnostics(os.getpid(), dict(os.environ), tmp_path)
    assert result.get("diagnostics") != "unavailable"
    assert result["processes"]["installer"] == 1
    assert result["observedStage"] == "no-files-yet"
