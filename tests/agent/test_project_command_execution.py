"""One-shot project commands use fake secrets, never a real vault."""

import base64
import importlib
import json
import os
import re
import shlex
import sys
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path
from urllib.parse import quote

import psutil
import pytest

from agent.vault_backends.project_commands.execution import orchestrator, posix

from hermes_constants import get_hermes_home


def test_redactor_scrubs_overlaps_and_common_encodings():
    redaction = importlib.import_module("agent.vault_backends.project_commands.redaction")
    secret = 'fäke.["pass/ +?'
    variants = [secret, json.dumps(secret)[1:-1], quote(secret, safe=""),
                base64.b64encode(secret.encode()).decode(), secret.encode().hex()]
    redact = redaction.Redactor([secret, "fäke"])
    for variant in variants:
        assert redact.scrub(variant) == "[REDACTED]"
    assert redact.scrub("unrelated output") == "unrelated output"


@pytest.mark.parametrize("key", ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE",
                                      "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH",
                                      "MSYS_NO_PATHCONV", "MSYS2_ARG_CONV_EXCL", "SHELL", "PWD"])
def test_runtime_control_bindings_are_rejected_before_admission(tmp_path, key):
    from agent.vault_backends.project_commands import execution, service

    with pytest.raises(ValueError):
        service._bindings({key: "bw:fixture"})

    @contextmanager
    def admission():
        pytest.fail("Runtime controls must be refused before admission")
        yield

    for spelling in (key, key.lower()):
        result = execution.execute("echo must-not-run", tmp_path, {spelling: "fixture-value"}, 5,
                                   admission=admission, cancelled=lambda: False)
        assert result["output_withheld"] and result["exit_code"] is None


@pytest.mark.platforms("posix")
def test_execution_is_private_scrubbed_and_inside_admission(tmp_path, monkeypatch, caplog):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    secret = "fake-password-.[/?+é"
    monkeypatch.setenv("PARENT_CREDENTIAL", "not-for-the-child")
    monkeypatch.setenv("BASH_ENV", str(tmp_path / "startup"))
    (tmp_path / "startup").write_text("echo startup-ran")
    active = False
    original = posix.subprocess.Popen
    seen = {}

    def spawn(*args, **kwargs):
        assert active
        assert secret not in repr(args)
        seen.update(kwargs)
        assert Path(kwargs["env"]["HOME"]).stat().st_mode & 0o777 == 0o700
        assert Path(kwargs["env"]["TMPDIR"]).stat().st_mode & 0o777 == 0o700
        return original(*args, **kwargs)

    @contextmanager
    def admission():
        nonlocal active
        active = True
        try:
            yield
        finally:
            active = False

    monkeypatch.setattr(posix.subprocess, "Popen", spawn)
    result = execution.execute(
        'printf "%s\\n" "$TOKEN"; printf "%s" "$TOKEN" >&2; '
        'printf "%s|%s|%s\\n" "${PARENT_CREDENTIAL-unset}" "${BASH_ENV-unset}" "$PWD"; '
        'printf "%s\\n%s\\n" "$HOME" "$TMPDIR"',
        tmp_path, {"TOKEN": secret}, 5, admission=admission, cancelled=lambda: False)
    assert result["exit_code"] == 0
    assert result["stdout"].startswith("[REDACTED]\nunset|unset|")
    assert result["stderr"] == "[REDACTED]"
    assert secret not in repr(result) + caplog.text
    assert "startup-ran" not in result["stdout"]
    assert seen["env"]["TOKEN"] == secret
    assert set(seen["env"]) <= {
        "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "USER", "LOGNAME", "HOME", "TMPDIR", "TOKEN"}
    assert not Path(seen["env"]["HOME"]).exists()
    assert not Path(seen["env"]["TMPDIR"]).exists()
    assert Path(seen["env"]["HOME"]).is_relative_to(get_hermes_home() / "cache")
    assert "TOKEN" not in os.environ
    assert os.environ["PARENT_CREDENTIAL"] == "not-for-the-child"


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("stop", ["timeout", "cancel", "background"])
def test_execution_stops_owned_processes_and_cleans_private_home(tmp_path, stop):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    marker = tmp_path / "child.pid"
    home_marker = tmp_path / "home"
    python = shlex.quote(sys.executable)
    child = 'import time; time.sleep(30)'
    command = (f'{python} -c {shlex.quote(child)} & echo $! > {shlex.quote(str(marker))}; '
               f'printf "%s" "$HOME" > {shlex.quote(str(home_marker))}; '
               'printf "%s" "$TOKEN"; ' + ("exit 0" if stop == "background" else "wait"))
    polls = []

    def cancelled():
        polls.append(None)
        return stop == "cancel" and marker.exists()

    started = time.monotonic()
    result = execution.execute(command, tmp_path, {"TOKEN": "fake-child-password"},
                               0.3 if stop == "timeout" else 5,
                               admission=nullcontext, cancelled=cancelled)
    assert result["timed_out"] == (stop == "timeout")
    assert result["cancelled"] == (stop == "cancel")
    assert result["stdout"] == "[REDACTED]"
    assert time.monotonic() - started < 8
    assert polls
    assert not Path(home_marker.read_text()).exists()
    pid = int(marker.read_text())
    try:
        assert psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        pass


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("stream", [1, 2])
def test_output_overflow_withholds_both_streams_without_spill(tmp_path, stream):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    script = (f'import os; os.write({3 - stream}, b"fake-prefix"); '
              f'os.write({stream}, b"x" * (1024 * 1024 + 1))')
    command = f'{shlex.quote(sys.executable)} -c {shlex.quote(script)}'
    before = set(tmp_path.iterdir())
    result = execution.execute(command, tmp_path, {"TOKEN": "fake-prefix-secret"}, 5,
                               admission=nullcontext, cancelled=lambda: False)
    assert result["output_withheld"] is True
    assert result["stdout"] == result["stderr"] == ""
    assert set(tmp_path.iterdir()) == before
    assert not list((get_hermes_home() / "cache").glob("secure-command-*"))


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("key", ["BASH_ENV", "ENV", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "HOME", "TMPDIR", "BASH_FUNC_bad%%", "bad-name", "IFS"])
def test_delivery_cannot_reenable_startup_hooks_or_replace_runtime_environment(tmp_path, key):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    marker = tmp_path / "ran"
    result = execution.execute(f'touch {shlex.quote(str(marker))}', tmp_path, {key: "fake-value"}, 5,
                               admission=nullcontext, cancelled=lambda: False)
    assert result["output_withheld"]
    assert result["exit_code"] is None
    assert not marker.exists()


def test_redactor_covers_lowercase_url_escapes_json_slashes_and_unpadded_base64():
    redaction = importlib.import_module("agent.vault_backends.project_commands.redaction")
    secret = "fake/é+?"
    redact = redaction.Redactor([secret])
    assert redact.scrub("fake%2f%c3%a9%2b%3f") == "[REDACTED]"
    assert redact.scrub(json.dumps(secret)[1:-1].replace("/", "\\/")) == "[REDACTED]"
    assert redact.scrub(base64.b64encode(secret.encode()).decode().rstrip("=")) == "[REDACTED]"


@pytest.mark.platforms("posix")
def test_keyboard_interrupt_is_safe_cancellation_with_process_cleanup(tmp_path, caplog):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    marker = tmp_path / "pid"
    fake = "fake-interruption-secret"

    def interrupted():
        if marker.exists():
            raise KeyboardInterrupt(fake)
        return False

    result = execution.execute(f'echo $$ > {shlex.quote(str(marker))}; sleep 30 & wait',
                               tmp_path, {"TOKEN": fake}, 5,
                               admission=nullcontext, cancelled=interrupted)
    assert result["cancelled"]
    assert result["stdout"] == result["stderr"] == ""
    assert fake not in repr(result) + caplog.text
    assert not psutil.pid_exists(int(marker.read_text()))
    assert not list((get_hermes_home() / "cache").glob("secure-command-*"))


def test_redaction_does_not_put_values_in_global_regex_cache(monkeypatch):
    redaction = importlib.import_module("agent.vault_backends.project_commands.redaction")
    secret = "fake-cache-retention-password"
    compile_regex = re.compile

    def no_secret_patterns(pattern, *args, **kwargs):
        assert re.escape(secret) not in pattern
        return compile_regex(pattern, *args, **kwargs)

    monkeypatch.setattr(re, "compile", no_secret_patterns)
    redact = redaction.Redactor([secret, "REDACTED"])
    assert redact.scrub(secret + "\0unchanged") == "[REDACTED]\0unchanged"


@pytest.mark.parametrize("values", [[""], ["fake\0password"], ["a" * 16_385],
                                    ["fake"] * 65, ["é" * 8_192] * 4, [None], [float("nan")]])
def test_redactor_rejects_invalid_values_and_budgets_with_fixed_errors(values):
    redaction = importlib.import_module("agent.vault_backends.project_commands.redaction")
    with pytest.raises(redaction.RedactionError, match="^Secure command redaction unavailable\\.$"):
        redaction.Redactor(values)


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("where", ["admit", "spawn", "poll", "scrub", "release"])
def test_exceptions_never_return_or_log_raw_secret_and_always_cleanup(tmp_path, monkeypatch, caplog, where):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    fake = "fake-exception-password"
    processes = []
    popen = posix.subprocess.Popen

    def fail(*args, **kwargs):
        raise RuntimeError(fake)

    def spawn(*args, **kwargs):
        if where == "spawn":
            fail()
        process = popen(*args, **kwargs)
        processes.append(process)
        return process

    @contextmanager
    def admission():
        if where == "admit":
            fail()
        yield
        if where == "release":
            fail()

    if where == "scrub":
        monkeypatch.setattr(orchestrator.Redactor, "scrub", fail)
    monkeypatch.setattr(posix.subprocess, "Popen", spawn)
    polls = 0

    def cancelled():
        nonlocal polls
        polls += 1
        if where == "poll" and polls > 1:
            fail()
        return False

    result = execution.execute('printf "%s" "$TOKEN"', tmp_path, {"TOKEN": fake}, 5,
                               admission=admission, cancelled=cancelled)
    assert result["output_withheld"]
    assert result["stdout"] == result["stderr"] == ""
    assert result["error"] == "Secure command execution failed."
    assert fake not in repr(result) + caplog.text
    assert all(process.poll() is not None for process in processes)
    assert all(process.stdout.closed and process.stderr.closed for process in processes)
    assert not list((get_hermes_home() / "cache").glob("secure-command-*"))


@pytest.mark.platforms("posix")
def test_private_directory_cleanup_failure_is_not_a_cleanup_ack(tmp_path, monkeypatch):
    from agent.vault_backends.project_commands.execution import execute

    temporary = orchestrator.tempfile.TemporaryDirectory

    def failing_directory(*args, **kwargs):
        directory = temporary(*args, **kwargs)
        cleanup = directory.cleanup

        def fail():
            cleanup()
            raise OSError("fixture-cleanup-password")

        directory.cleanup = fail
        return directory

    monkeypatch.setattr(orchestrator.tempfile, "TemporaryDirectory", failing_directory)
    result = execute("true", tmp_path, {"TOKEN": "fixture-cleanup-password"}, 5,
                     admission=nullcontext, cancelled=lambda: False)
    assert result["_cleanup_confirmed"] is False
    assert result["output_withheld"] and result["stdout"] == result["stderr"] == ""
    assert "fixture-cleanup-password" not in repr(result)


@pytest.mark.platforms("posix")
def test_cancelled_admission_never_spawns(tmp_path):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    marker = tmp_path / "should-not-run"
    result = execution.execute(f'touch {shlex.quote(str(marker))}', tmp_path, {"TOKEN": "fake-password"}, 5,
                               admission=nullcontext, cancelled=lambda: True)
    assert result["cancelled"]
    assert result["exit_code"] is None
    assert not marker.exists()


@pytest.mark.platforms("windows")
def test_windows_runs_bash_with_secret_environment_inside_admission(tmp_path, monkeypatch, caplog):
    from agent.vault_backends.project_commands import execution
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor

    active = False
    spawn = Supervisor.create_root
    resume = Supervisor.resume_root
    calls = []

    @contextmanager
    def admission():
        nonlocal active
        active = True
        try:
            yield
        finally:
            active = False

    def checked_spawn(owner):
        assert active
        assert "fake-password" not in repr(owner.argv)
        calls.append("create")
        return spawn(owner)

    def checked_resume(owner):
        assert active
        calls.append("resume")
        return resume(owner)

    monkeypatch.setattr(Supervisor, "create_root", checked_spawn)
    monkeypatch.setattr(Supervisor, "resume_root", checked_resume)
    result = execution.execute('printf "%s" "$TOKEN"; printf "%s" "$TOKEN" >&2',
                               tmp_path, {"TOKEN": "fake-password"}, 10,
                               admission=admission, cancelled=lambda: False)
    assert calls == ["create", "resume"]
    assert result["exit_code"] == 0 and not result["output_withheld"]
    assert result["stdout"] == result["stderr"] == "[REDACTED]"
    assert result["_cleanup_confirmed"] is True
    assert "fake-password" not in repr(result) + caplog.text


@pytest.mark.platforms("posix")
def test_parent_termination_error_still_sweeps_group_and_closes_pipes(tmp_path, monkeypatch):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    processes = []
    popen = posix.subprocess.Popen

    def spawn(*args, **kwargs):
        process = popen(*args, **kwargs)
        processes.append(process)

        def fail():
            raise OSError("fake-termination-secret")

        process.terminate = fail
        return process

    monkeypatch.setattr(posix.subprocess, "Popen", spawn)
    try:
        result = execution.execute("sleep 30 & wait", tmp_path, {"TOKEN": "fake-termination-secret"},
                                   0.1, admission=nullcontext, cancelled=lambda: False)
        assert result["output_withheld"]
        assert processes[0].poll() is not None
        assert processes[0].stdout.closed and processes[0].stderr.closed
        assert "fake-termination-secret" not in repr(result)
    finally:
        for process in processes:
            process.kill()
            posix._kill_process_group_posix(process)
            process.wait(timeout=3)
            process.stdout.close()
            process.stderr.close()


@pytest.mark.platforms("posix")
@pytest.mark.live_system_guard_bypass
def test_incomplete_capture_from_escaped_pipe_holder_withholds_both_streams(tmp_path):
    execution = importlib.import_module("agent.vault_backends.project_commands.execution")
    pid_file = tmp_path / "escaped.pid"
    script = ('import os,pathlib,time; os.setsid(); '
              f'pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); '
              'os.write(1,b"fake-secret-prefix"); time.sleep(30)')
    command = (f'{shlex.quote(sys.executable)} -c {shlex.quote(script)} & '
               f'while [ ! -s {shlex.quote(str(pid_file))} ]; do :; done; echo safe >&2')
    try:
        result = execution.execute(command, tmp_path, {"TOKEN": "fake-secret-prefix-suffix"}, 5,
                                   admission=nullcontext, cancelled=lambda: False)
        assert result["output_withheld"]
        assert result["stdout"] == result["stderr"] == ""
    finally:
        if pid_file.exists():
            try:
                psutil.Process(int(pid_file.read_text())).kill()
            except psutil.NoSuchProcess:
                pass