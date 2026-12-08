"""Bounded in-memory concurrent pipe capture; never log or spill child bytes."""

from collections.abc import Callable
from io import BufferedReader
import subprocess
import threading
import time

Read = Callable[[BufferedReader, threading.Event], bytes | None]


def _read(pipe: BufferedReader, stopped: threading.Event) -> bytes:
    return pipe.read1(65_536)


class _Capture:
    def __init__(self, read: Read):
        self.read = read
        self.streams = [bytearray(), bytearray()]
        self.eof = [False, False]
        self.failed = threading.Event()
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.threads: list[threading.Thread] = []

    def start(self, process: subprocess.Popen) -> None:
        for index, pipe in enumerate((process.stdout, process.stderr)):
            assert pipe is not None
            # health: allow HX012 -- readers touch only run-local pipes, events and bytearrays; no profile reads
            thread = threading.Thread(target=self._drain, args=(index, pipe), daemon=True,
                                      name="secure-command-pipe")
            thread.start()
            self.threads.append(thread)

    def _drain(self, index: int, pipe: BufferedReader) -> None:
        try:
            while not self.stopped.is_set() and not self.failed.is_set():
                block = self.read(pipe, self.stopped)
                if block is None:
                    self.stopped.wait(0.025)
                    continue
                if not block:
                    self.eof[index] = True
                    return
                with self.lock:
                    if sum(map(len, self.streams)) + len(block) > 1_048_576:
                        self.failed.set()
                        return
                    self.streams[index].extend(block)
        except BaseException:  # health: allow BLE001 -- raw pipe exceptions may contain delivered values; retain only a failure bit
            self.failed.set()

    def finish(self) -> list[bytearray]:
        deadline = time.monotonic() + 2
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))
        self.stopped.set()
        for thread in self.threads:
            thread.join(timeout=0.2)
        if self.failed.is_set() or not all(self.eof) or any(t.is_alive() for t in self.threads):
            for stream in self.streams:
                stream.clear()
            raise ValueError("Secure command output unavailable.")
        return self.streams


def collect(process: subprocess.Popen, timeout: float, cancelled: Callable[[], bool], result: dict,
            *, stop: Callable[[], None], read: Read = _read) -> list[bytearray]:
    """Stop the tree before joining readers; cancellation does not expose partially filtered bytes."""
    capture = _Capture(read)
    deadline = time.monotonic() + timeout
    try:
        capture.start(process)
        while True:
            if cancelled():
                result["cancelled"] = True
                break
            if time.monotonic() >= deadline:
                result["timed_out"] = True
                break
            if capture.failed.is_set() or process.poll() is not None:
                break
            capture.failed.wait(0.025)
    finally:
        try:
            stop()
        finally:
            streams = capture.finish()
    return streams
