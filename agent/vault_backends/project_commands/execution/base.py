"""Per-run process ownership interface; no authorization or secret lookup lives here."""

from collections.abc import Callable
from pathlib import Path
import subprocess
from typing import Protocol


class SpawnCancelled(Exception):
    """Caller-side authority was revoked before a suspended root could resume."""


class Runner(Protocol):
    process: subprocess.Popen | None
    cleanup_confirmed: bool

    def spawn(self, shell: str, command: str, workdir: Path, env: dict[str, str], *,
              cancelled: Callable[[], bool] = lambda: False) -> None: ...

    def collect(self, timeout: float, cancelled: Callable[[], bool], result: dict) -> list[bytearray]: ...

    def finish(self) -> None: ...