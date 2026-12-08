"""POSIX foreground process groups and selector-based bounded capture."""

from collections.abc import Callable
from pathlib import Path
import os
import selectors
import subprocess
import time

from gateway.status import get_process_start_time
from terminal_backends.local import _kill_process_group_posix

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



class PosixRunner:
    def __init__(self):
        self.process: subprocess.Popen | None = None
        self.cleanup_confirmed = True

    def spawn(self, shell: str, command: str, workdir: Path, env: dict[str, str], *,
              cancelled: Callable[[], bool] = lambda: False) -> None:
        self.process = subprocess.Popen(
            [shell, "--noprofile", "--norc", "-c", command], cwd=workdir, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            # detached-spawn: ok — awaited foreground command; timeout/cancellation kills its whole group
            start_new_session=True, close_fds=True)
        self.cleanup_confirmed = False
        self.process._hermes_pgid = self.process.pid
        self.process._hermes_pgid_start = get_process_start_time(self.process.pid)

    def collect(self, timeout: float, cancelled: Callable[[], bool], result: dict):
        assert self.process is not None
        return _collect(self.process, timeout, cancelled, result)

    def finish(self) -> None:
        if self.process is not None:
            _finish(self.process)
            self.cleanup_confirmed = True