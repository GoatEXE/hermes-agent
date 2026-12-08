"""The local transport can use Git Bash without a PATH entry."""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from types import MappingProxyType

import pytest


@pytest.mark.platforms("windows")
def test_local_transport_finds_conventional_bash_without_path(monkeypatch, tmp_path):
    from terminal_backends.local import _find_bash

    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    conventional = program_files / "Git/bin/bash.exe"
    if not conventional.is_file():
        pytest.skip("a conventional Git for Windows installation is required")

    monkeypatch.setenv("ProgramFiles", str(program_files))
    monkeypatch.setenv("HERMES_RUNTIME_DIR", str(tmp_path / "tools"))
    empty_bin = tmp_path / "empty-bin"
    alias_bin = tmp_path / "WindowsApps"
    empty_bin.mkdir()
    alias_bin.mkdir()
    (alias_bin / "bash.exe").write_bytes(b"unusable execution alias")
    monkeypatch.setenv("PATHEXT", ".EXE;.CMD")

    for directory in (empty_bin, alias_bin):
        monkeypatch.setenv("PATH", str(directory))
        selected = _find_bash()
        assert Path(selected) == conventional
        child = subprocess.run(
            [selected, "--noprofile", "--norc", "-c", "printf shell-ready"],
            cwd=tmp_path, capture_output=True, text=True, timeout=10,
            check=False,
        )
        assert child.returncode == 0, child.stderr
        assert child.stdout == "shell-ready"


@pytest.mark.platforms("posix")
def test_clean_probe_env_blocks_ambient_bash_startup_without_mutating_parent(monkeypatch, tmp_path):
    from pm import shell

    host_bash = shutil.which("bash")
    if host_bash is None:
        pytest.skip("host Bash is required")
    marker = tmp_path / "startup-marker"
    startup = tmp_path / "startup.sh"
    startup.write_text(f"printf startup > {shlex.quote(str(marker))}\n")
    monkeypatch.setenv("BASH_ENV", str(startup))
    monkeypatch.setenv("ENV", str(startup))
    monkeypatch.setenv("PROBE_PARENT_CREDENTIAL", "fixture-only")
    monkeypatch.setattr(shell, "_staged_bash", lambda: host_bash)
    parent_env = dict(os.environ)

    # The ordinary discovery path deliberately retains its ambient startup behavior.
    assert shell.bash() == host_bash
    assert marker.read_text() == "startup"
    marker.unlink()

    clean_env = MappingProxyType({"HOME": str(tmp_path), "PATH": os.defpath})
    assert shell.bash(probe_env=clean_env) == host_bash
    assert not marker.exists()
    assert dict(os.environ) == parent_env
    assert dict(clean_env) == {"HOME": str(tmp_path), "PATH": os.defpath}


@pytest.mark.platforms("windows")
def test_windows_clean_probe_env_blocks_real_git_bash_startup(monkeypatch, tmp_path):
    from agent.vault_backends.project_commands.environment import clean_environment
    from pm import shell

    # Resolve a working native shell before introducing the startup control.
    initial_env = clean_environment(dict(os.environ), "win32", str(tmp_path))
    host_bash = shell.bash(probe_env=initial_env)
    if host_bash is None:
        pytest.skip("a working Git for Windows Bash installation is required")

    monkeypatch.chdir(tmp_path)
    marker = tmp_path / "startup-marker"
    startup = tmp_path / "startup.sh"
    startup.write_text("printf startup > startup-marker\n", encoding="utf-8", newline="\n")
    # Git Bash accepts drive-qualified forward-slash paths, not Python's backslashes.
    monkeypatch.setenv("BASH_ENV", startup.as_posix())
    monkeypatch.setenv("ENV", startup.as_posix())
    monkeypatch.setenv("PROBE_PARENT_CREDENTIAL", "fixture-only")
    parent_env = dict(os.environ)
    clean_env = MappingProxyType(clean_environment(parent_env, "win32", str(tmp_path)))
    clean_snapshot = dict(clean_env)
    assert not {"BASH_ENV", "ENV", "PROBE_PARENT_CREDENTIAL"}.intersection(clean_env)
    assert not marker.exists()

    # This must source the marker: a clean-probe-only check could pass vacuously.
    assert shell.bash() == host_bash
    assert marker.read_text(encoding="utf-8") == "startup"
    marker.unlink()
    assert bool(dict(os.environ) == parent_env), "ambient probe mutated parent environment"

    assert shell.bash(probe_env=clean_env) == host_bash
    assert not marker.exists()
    assert bool(dict(os.environ) == parent_env), "clean probe mutated parent environment"
    assert dict(clean_env) == clean_snapshot


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("missing", [False, True])
def test_real_unusable_probe_is_false_with_clean_env(tmp_path, missing):
    from pm import shell

    candidate = tmp_path / "not-bash"
    if not missing:
        candidate.write_bytes(b"not an executable format\x00")
        candidate.chmod(0o700)
    assert shell._bash_starts(str(candidate), env={"HOME": str(tmp_path)}) is False


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("on_path", [None, "/operator/bin/bash"])
def test_clean_probe_env_does_not_change_posix_candidate_selection(monkeypatch, tmp_path, on_path):
    from pm import shell

    candidate = tmp_path / "bash"
    candidate.touch(mode=0o700)
    monkeypatch.setenv("SHELL", str(candidate))
    monkeypatch.setattr(shell, "_staged_bash", lambda: None)
    monkeypatch.setattr(shell.shutil, "which", lambda name: on_path)

    def candidates(env):
        assert env is os.environ
        assert env["SHELL"] == str(candidate)
        return [str(candidate)]

    def unexpected_probe(candidate):
        pytest.fail("POSIX discovery must not add startup probes")

    monkeypatch.setattr(shell, "posix_bash_candidates", candidates)
    monkeypatch.setattr(shell, "_bash_starts", unexpected_probe)
    assert shell.bash(probe_env={"SHELL": "/private/non-bash"}) == (on_path or str(candidate))


@pytest.mark.platforms("windows")
def test_clean_probe_env_keeps_windows_operator_candidates(monkeypatch, tmp_path):
    from pm import shell

    candidate = tmp_path / "bash.exe"
    candidate.touch()
    monkeypatch.setenv("HERMES_GIT_BASH_PATH", str(candidate))
    monkeypatch.setattr(shell, "_staged_bash", lambda: None)
    monkeypatch.setattr(shell.shutil, "which", lambda name: None)

    def candidates(on_path, env):
        assert env is os.environ
        assert env["HERMES_GIT_BASH_PATH"] == str(candidate)
        return [str(candidate)]

    def run(argv, **kwargs):
        assert argv == [str(candidate), "-c", "exit 0"]
        assert kwargs["env"] == {"PATH": "private-bin"}
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(shell, "windows_bash_candidates", candidates)
    monkeypatch.setattr(shell.subprocess, "run", run)
    assert shell.bash(probe_env={"PATH": "private-bin"}) == str(candidate)
