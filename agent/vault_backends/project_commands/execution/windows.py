"""Native Windows Git Bash children with per-run Job Object ownership."""

from collections.abc import Callable
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import threading

from agent.vault_backends.project_commands import capture
from hermes_cli.local_runtime import processes


def _pipe_reader():
    """Peek before reading: a reader can always stop even if a descendant holds a pipe."""
    import msvcrt

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                  ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    api.PeekNamedPipe.restype = wintypes.BOOL

    def read(pipe, stopped: threading.Event) -> bytes | None:
        available = wintypes.DWORD()
        handle = msvcrt.get_osfhandle(pipe.fileno())
        if not api.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
            if ctypes.get_last_error() in {109, 232}:  # broken pipe / no data: all writers closed
                return b""
            raise OSError("Secure command pipe unavailable.")
        if available.value:
            return os.read(pipe.fileno(), min(65_536, available.value))
        return None

    return read


class WindowsRunner:
    def __init__(self):
        self.process: subprocess.Popen | None = None
        self.job = None
        self.cleanup_confirmed = True

    def spawn(self, shell: str, command: str, workdir: Path, env: dict[str, str]) -> None:
        self.cleanup_confirmed = False
        try:
            self.process, self.job = processes.spawn_server(
                [shell, "--noprofile", "--norc", "-c", command], cwd=workdir, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW, close_fds=True, completion_barrier=True)
        except processes.ProcessCleanupUnconfirmed:
            raise
        except BaseException:
            # spawn_server waits for setup-failure cleanup, or raises the classification above.
            self.cleanup_confirmed = True
            raise

    def _stop(self) -> None:
        assert self.process is not None and self.job is not None
        self.job.terminate_and_wait(timeout=10)
        self.process.wait(timeout=2)

    def collect(self, timeout: float, cancelled: Callable[[], bool], result: dict) -> list[bytearray]:
        assert self.process is not None
        return capture.collect(self.process, timeout, cancelled, result,
                               stop=self._stop, read=_pipe_reader())

    def finish(self) -> None:
        if self.process is None:
            return
        try:
            self._stop()
        finally:
            try:
                if self.job is not None:
                    self.job.close()
            finally:
                for pipe in (self.process.stdout, self.process.stderr):
                    if pipe is not None:
                        pipe.close()
                self.process._handle.Close()
        self.cleanup_confirmed = True
