"""One-shot POSIX secret-bearing commands, separate from the terminal registry.

The caller binds the owning profile, validates authority in ``admission``, and
registers its cancellation lease BEFORE yielding that context manager. Spawn is
inside that guard; execution and polling are outside it. This is not a sandbox:
commands can transmit secrets or write files, and descendants that escape the
process group cannot be guaranteed contained. Output redaction is best effort.
"""

import math
import os
import re
import selectors
import subprocess
import tempfile
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path

from gateway.status import get_process_start_time
from hermes_constants import get_hermes_home
from hermes_platform.host.facts import os_family
from hermes_platform.resolver import locate_command
from terminal_backends.local import build_subprocess_env, _kill_process_group_posix

from agent.vault_backends.project_commands.redaction import Redactor


def _stop(process: subprocess.Popen) -> None:
    """Stop the parent first so it cannot replenish children during the sweep."""
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=0.2)
    finally:
        _kill_process_group_posix(process)


def _finish(process: subprocess.Popen) -> None:
    try:
        _stop(process)
    finally:
        for pipe in (process.stdout, process.stderr):
            if pipe is not None:
                pipe.close()


def _read_ready(selector: selectors.BaseSelector, streams: list[bytearray], wait: float) -> bool:
    ready = selector.select(wait)
    for key, _ in ready:
        block = os.read(key.fd, 65_536)
        if block:
            if sum(len(stream) for stream in streams) + len(block) > 1_048_576:
                raise ValueError("Secure command output unavailable.")
            streams[key.data].extend(block)
        else:
            selector.unregister(key.fd)
    return bool(ready)


def _collect(process: subprocess.Popen, timeout: float, cancelled: Callable[[], bool], result: dict):
    streams = [bytearray(), bytearray()]
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        for index, pipe in enumerate((process.stdout, process.stderr)):
            assert pipe is not None
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, index)
        try:
            while True:
                if cancelled():
                    result["cancelled"] = True
                    break
                if time.monotonic() >= deadline:
                    result["timed_out"] = True
                    break
                _read_ready(selector, streams, 0.025)
                if process.poll() is not None:
                    break
        finally:
            _stop(process)
        # An escaped descendant may hold a pipe forever: never wait for its EOF.
        drain_deadline = time.monotonic() + 0.15
        while time.monotonic() < drain_deadline and _read_ready(selector, streams, 0):
            pass
        if selector.get_map():
            raise ValueError("Secure command output incomplete.")
    return streams


def execute(
    command: str, workdir: Path, deliveries: dict[str, str], timeout: float, *,
    admission: Callable[[], AbstractContextManager], cancelled: Callable[[], bool],
) -> dict:
    """Return only scrubbed streams or a fixed-text failure; never raw errors."""
    result = {"exit_code": None, "timed_out": False, "cancelled": False,
              "output_withheld": True, "stdout": "", "stderr": ""}
    try:
        redact = Redactor(deliveries.values())
        for key in deliveries:
            if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                    or key.startswith(("BASH", "LD_", "DYLD_", "LC_"))
                    or key in {"ENV", "SHELLOPTS", "PS4", "PROMPT_COMMAND", "IFS", "CDPATH",
                               "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "USER", "LOGNAME", "LANG", "TZ"}):
                raise ValueError()
        if os_family() not in {"linux", "darwin"}:
            raise ValueError()
        if not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError()
        shell = locate_command("/bin/bash").command
        if not shell:
            raise ValueError()
        base = build_subprocess_env(strip_launch_profile=True)
        env = {key: value for key, value in base.items() if key in {
            "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "USER", "LOGNAME"}}
        cache = get_hermes_home() / "cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="secure-command-", dir=cache) as private:
            env.update(deliveries)
            env.update(HOME=private, TMPDIR=private)
            process = None
            try:
                with admission():
                    if cancelled():
                        result["cancelled"] = True
                        return result
                    process = subprocess.Popen(
                        [*shell, "--noprofile", "--norc", "-c", command], cwd=workdir,
                        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        # detached-spawn: ok — awaited foreground command; timeout/cancellation kills its whole group
                        start_new_session=True, close_fds=True)
                    process._hermes_pgid = process.pid  # type: ignore[attr-defined]
                    process._hermes_pgid_start = get_process_start_time(process.pid)  # type: ignore[attr-defined]
                stdout, stderr = _collect(process, timeout, cancelled, result)
                result.update(exit_code=process.returncode, stdout=redact.scrub(stdout.decode("utf-8", "replace")),
                              stderr=redact.scrub(stderr.decode("utf-8", "replace")), output_withheld=False)
            finally:
                if process is not None:
                    _finish(process)
    except KeyboardInterrupt:
        result.update(stdout="", stderr="", output_withheld=True, cancelled=True,
                      error="Secure command interrupted.")
    except BaseException:  # health: allow BLE001 -- Privacy boundary: exceptions and tracebacks can contain child secrets; return only fixed text.
        result.update(stdout="", stderr="", output_withheld=True, error="Secure command execution failed.")
    return result
