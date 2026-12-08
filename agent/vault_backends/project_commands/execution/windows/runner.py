"""Native Windows Git Bash children with per-run Job Object ownership."""

from collections.abc import Callable
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import threading

from agent.vault_backends.project_commands import capture
from agent.vault_backends.project_commands.execution.base import SpawnCancelled
from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor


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
        self.owner: Supervisor | None = None
        self.cleanup_confirmed = True
        self._cleanup_failed = False

    def spawn(self, shell: str, command: str, workdir: Path, env: dict[str, str], *,
              cancelled: Callable[[], bool] = lambda: False) -> None:
        self.cleanup_confirmed = False
        owner = self.owner = Supervisor(shell, command, workdir, env)
        owner.start()
        if not owner.ready.wait(5):
            owner.stop.set()
            raise OSError("Secure command creation unavailable.")
        self.process, self.job = owner.process, owner.job
        if owner.failed or owner.done.is_set():
            raise OSError("Secure command creation unavailable.")
        # The CALLER still holds admission. Never move this authority callback to
        # the debug owner, which must not reacquire the registry's guard.
        try:
            if cancelled():
                raise SpawnCancelled()
            owner.allow = True
        finally:
            owner.authorize.set()
        if not owner.resumed.wait(5) or owner.failed:
            owner.stop.set()
            raise OSError("Secure command resume unavailable.")

    def _stop(self) -> None:
        assert self.owner is not None
        self.owner.stop.set()
        self.owner.authorize.set()
        if self._cleanup_failed:
            raise OSError("Secure command cleanup unconfirmed.")
        try:
            if not self.owner.done.wait(10.5) or not self.owner.cleanup_confirmed:
                raise OSError("Secure command cleanup unconfirmed.")
            self.process = self.owner.process
            if self.process is not None:
                self.process.wait(timeout=0)
        except BaseException:
            # A late owner completion cannot repair this attempt's lost budget
            # or failed root wait on a second finish call.
            self._cleanup_failed = True
            raise

    def collect(self, timeout: float, cancelled: Callable[[], bool], result: dict) -> list[bytearray]:
        assert self.process is not None
        return capture.collect(self.process, timeout, cancelled, result,
                               stop=self._stop, read=_pipe_reader())

    def finish(self) -> None:
        if self.owner is None:
            return
        try:
            self._stop()
        finally:
            self.process, self.job = self.owner.process, self.owner.job
            # Never close Popen's original handle until its actual native wait /
            # returncode. A timed-out owner retains it, rather than faking an RC
            # and making Popen's destructor poll a closed handle.
            if self.owner.done.is_set() and self.process is not None:
                for pipe in (self.process.stdout, self.process.stderr):
                    if pipe is not None:
                        pipe.close()
                if self.process.returncode is not None:
                    self.process._handle.Close()
        self.cleanup_confirmed = True
