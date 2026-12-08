"""Installer supervision contracts; synthetic tests are not native installation proof."""
import subprocess

import pytest

from scripts.fork_release import smoke


@pytest.mark.parametrize("elapsed", [30, 42])
def test_installer_timeout_observes_live_process_then_fails(tmp_path, monkeypatch, elapsed):
    events = []

    class Installer:
        pid = 123
        returncode = None

        def wait(self, timeout=None):
            events.append(("wait", timeout))
            if self.returncode is None:
                assert timeout is not None
                raise subprocess.TimeoutExpired("synthetic", timeout)
            return self.returncode

        def poll(self):
            return self.returncode

        def kill(self):
            events.append("kill")
            self.returncode = -1

    installer = Installer()
    clock = iter([0, elapsed])
    monkeypatch.setattr(smoke.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(smoke.subprocess, "Popen", lambda *args, **kwargs: installer)

    def observe(pid, env, work):
        assert installer.returncode is None
        events.append("observe")
        return {"processes": {"installer": 1}, "windows": 0, "titledWindows": 0}

    monkeypatch.setattr(smoke, "installer_diagnostics", observe, raising=False)
    with pytest.raises(subprocess.TimeoutExpired):
        smoke.run_nsis(r"C:\preview.exe", r"C:\install", {}, tmp_path)
    assert events == [("wait", 30), "observe", ("wait", 300 - elapsed), "observe", "kill", ("wait", 10)]
    log = (tmp_path / "native-smoke.log").read_text()
    assert "still-running" in log and "timed-out" in log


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
    assert '"installTimeoutSeconds": 300' in log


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
