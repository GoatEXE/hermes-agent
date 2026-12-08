"""Shared authority-agnostic delivery lifetime, bounded capture and output filtering."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
import math
from pathlib import Path
import sys
import tempfile

from agent.vault_backends.project_commands.environment import child_environment, valid_delivery_name
from agent.vault_backends.project_commands.execution.base import Runner, SpawnCancelled
from agent.vault_backends.project_commands.execution.posix import PosixRunner
from agent.vault_backends.project_commands.execution.windows import WindowsRunner
from agent.vault_backends.project_commands.redaction import Redactor
from hermes_constants import get_hermes_home
from hermes_dir_acl import make_user_dir, repair_user_dir
from hermes_platform.host.facts import os_family
from hermes_platform.resolver import locate_command
from pm import shell as managed_shell

_RUNNERS: dict[str, type[Runner]] = {"linux": PosixRunner, "darwin": PosixRunner, "win32": WindowsRunner}


def _shell(family: str, *, probe_env: dict[str, str]) -> str:
    if family == "win32":
        # Older Windows Pythons ignore mkdir(0700); never silently inherit a public DACL.
        if sys.version_info < (3, 13):
            raise ValueError("Secure command private directories unavailable.")
        resolved = managed_shell.bash(probe_env=probe_env)
    else:
        command = locate_command("/bin/bash").command
        resolved = command[0] if command else None
    if not resolved:
        raise ValueError("Secure command shell unavailable.")
    return resolved


@contextmanager
def _private_directory(result: dict) -> Iterator[str]:
    cache = make_user_dir(get_hermes_home() / "cache", mode=0o700, parents=True, exist_ok=True)
    directory = tempfile.TemporaryDirectory(prefix="secure-command-", dir=cache)
    try:
        repair_user_dir(directory.name)
        yield directory.name
    finally:
        confirmed = result["_cleanup_confirmed"]
        result["_cleanup_confirmed"] = False
        directory.cleanup()
        result["_cleanup_confirmed"] = confirmed


def execute(command: str, workdir: Path, deliveries: dict[str, str], timeout: float, *,
            admission: Callable[[], AbstractContextManager], cancelled: Callable[[], bool]) -> dict:
    """Only scrubbed streams or fixed errors cross this boundary. Host execution is not a sandbox."""
    result = {"exit_code": None, "timed_out": False, "cancelled": False, "output_withheld": True,
              "stdout": "", "stderr": "", "_cleanup_confirmed": True}
    runner: Runner | None = None
    try:
        redact = Redactor(deliveries.values())
        if any(not valid_delivery_name(key) for key in deliveries):
            raise ValueError()
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError()
        family = os_family()
        runner = _RUNNERS[family]()
        with _private_directory(result) as private:
            env = child_environment(family, private)
            shell = _shell(family, probe_env=dict(env))
            env.update(deliveries)
            try:
                with admission():
                    if cancelled():
                        result["cancelled"] = True
                        return result
                    result["_cleanup_confirmed"] = False
                    runner.spawn(shell, command, workdir, env, cancelled=cancelled)
                stdout, stderr = runner.collect(timeout, cancelled, result)
                assert runner.process is not None
                result.update(exit_code=runner.process.returncode,
                              stdout=redact.scrub(stdout.decode("utf-8", "replace")),
                              stderr=redact.scrub(stderr.decode("utf-8", "replace")), output_withheld=False)
            except SpawnCancelled:
                result["cancelled"] = True
            finally:
                runner.finish()
                result["_cleanup_confirmed"] = runner.cleanup_confirmed
    except KeyboardInterrupt:
        result.update(stdout="", stderr="", output_withheld=True, cancelled=True,
                      error="Secure command interrupted.")
    except BaseException:  # health: allow BLE001 -- privacy boundary: exceptions/tracebacks can contain child secrets; return fixed text only
        result.update(stdout="", stderr="", output_withheld=True, error="Secure command execution failed.")
    return result