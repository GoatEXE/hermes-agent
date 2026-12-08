"""The local Bash consumer must preserve source before any child argv conversion."""

import json
import shlex
import sys
from pathlib import Path

import pytest

from terminal_backends import local
from terminal_backends.local import LocalEnvironment
from tests.tools._child_env_fixtures import child_env as _isolated_child_env


@pytest.fixture(name="local_shell")
def _local_shell(_isolated_child_env, monkeypatch):  # health: allow F811 -- pytest injects the imported fixture by its name
    monkeypatch.setenv("TERMINAL_TEMP_DIR", str(_isolated_child_env))
    env = LocalEnvironment(cwd=str(_isolated_child_env), timeout=30)
    try:
        yield env
    finally:
        env.cleanup()


def _assert_literal_consumer(env, padding, login):
    # printf is a Bash builtin: this catches corruption before native child serialization.
    literal = "\\n|\\t|\\\\server\\share|C:\\new\\test|\\\"quoted\\\"|'single'|*?[]|@response|雪"
    source = Path(env.cwd) / "literal.txt"
    code = 'import json; print(json.dumps(["\\n", "\\\\", "\\\"", "雪"]))'
    command = (
        f"# {padding}\n"
        f"builtin printf '%s' {shlex.quote(literal)} > literal.txt\n"
        + shlex.join([Path(sys.executable).as_posix(), "-c", code])
    )
    proc = env._run_bash(command, login=login)
    result = env._wait_for_process(proc, timeout=30)
    assert result["returncode"] == 0, result
    assert source.read_text(encoding="utf-8") == literal
    assert json.loads(result["output"]) == ["\n", "\\", '"', "雪"]
    assert not list(Path(env.get_temp_dir()).glob("hermes-command-*.sh"))


@pytest.mark.platforms("windows")
@pytest.mark.parametrize("padding", ["short", "x" * 9_000], ids=["inline", "staged"])
@pytest.mark.parametrize("login", [False, True], ids=["nonlogin", "login"])
def test_windows_local_bash_preserves_literal_source(local_shell, padding, login, monkeypatch):
    bash = local._find_bash()
    popen = local.subprocess.Popen
    launches = []

    def observe(argv, **kwargs):
        launches.append((argv, kwargs.get("executable")))
        return popen(argv, **kwargs)

    monkeypatch.setattr(local, "_find_bash", lambda: bash)
    monkeypatch.setattr(local.subprocess, "Popen", observe)
    _assert_literal_consumer(local_shell, padding, login)
    assert len(launches) == 1
    argv, executable = launches[0]
    assert isinstance(argv, str)
    executable_matches_bash = executable == bash
    assert executable_matches_bash, "Bash executable selection changed"


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("login", [False, True], ids=["nonlogin", "login"])
def test_posix_local_bash_preserves_literal_source(local_shell, login):
    _assert_literal_consumer(local_shell, "short", login)


@pytest.mark.platforms("posix")
def test_posix_scope_wrapper_keeps_argv_and_environment(local_shell, monkeypatch):
    bash = local._find_bash()
    popen = local.subprocess.Popen
    captured = {}

    def scoped(argv, run_env):
        wrapped = [bash, "-c", 'exec "$@"', "scope-wrapper", *argv]
        captured["wrapped"] = wrapped
        captured["env"] = run_env
        return wrapped, "test-foreground.scope", run_env

    def observe(argv, **kwargs):
        captured["argv"] = argv
        captured["executable"] = kwargs.get("executable")
        captured["child_env"] = kwargs["env"]
        return popen(argv, **kwargs)

    monkeypatch.setattr(local, "_find_bash", lambda: bash)
    monkeypatch.setattr(local, "_foreground_scope_argv", scoped)
    monkeypatch.setattr(local.subprocess, "Popen", observe)
    proc = local_shell._run_bash("builtin printf '%s' 'literal\\n'")
    result = local_shell._wait_for_process(proc, timeout=30)
    assert result["returncode"] == 0, result
    assert result["output"] == "literal\\n"
    argv_identity_preserved = captured["argv"] is captured["wrapped"]
    environment_identity_preserved = captured["child_env"] is captured["env"]
    executable_is_unset = captured["executable"] is None
    assert argv_identity_preserved, "Scope wrapper argv identity changed"
    assert environment_identity_preserved, "Scope wrapper environment identity changed"
    assert executable_is_unset, "Scope wrapper executable override was set"
    assert proc._hermes_scope_unit == "test-foreground.scope"
    assert proc._hermes_owned_pgid is None
