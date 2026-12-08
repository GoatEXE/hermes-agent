"""Profile-local admission fences; never wait for cleanup inside a DB transaction.

Access changes conservatively cancel every command in their profile. An executor
signals ``done`` after process-group cleanup, BEFORE taking the admission guard
again. Cancellation checks never acquire this guard: revocation holds it while
waiting, preventing a new spawn from slipping ahead of the mutation.
"""
from __future__ import annotations

import threading
import os
from functools import wraps
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from hermes_constants import get_hermes_home, hermes_home_key


@dataclass(eq=False)
class Lease:
    session_id: str
    cancel: threading.Event = field(default_factory=threading.Event)
    done: threading.Event = field(default_factory=threading.Event)
    cleanup_confirmed: bool = False


class Registry:
    def __init__(self):
        self.pid = os.getpid()
        self.guard = threading.RLock()
        self._leases: list[Lease] = []
        self.generation = 0

    def add(self, lease: Lease) -> None:
        # Caller holds guard, including through Popen.
        self._prune()
        self._check_cleanup([entry for entry in self._leases if entry.done.is_set()])
        self._leases.append(lease)

    def _prune(self) -> None:
        self._leases[:] = [entry for entry in self._leases
                           if not (entry.done.is_set() and entry.cleanup_confirmed)]

    @staticmethod
    def _check_cleanup(entries: list[Lease]) -> None:
        if any(not entry.cleanup_confirmed for entry in entries):
            raise RuntimeError("Secret command cleanup unconfirmed.")

    @contextmanager
    def revoking(self, session_id: str | None = None):
        with self.guard:
            self.generation += 1
            self._prune()
            targets = [entry for entry in self._leases
                       if session_id is None or entry.session_id == session_id]
            for entry in targets:
                entry.cancel.set()
            for entry in targets:
                entry.done.wait()
            self._check_cleanup(targets)
            try:
                yield
            finally:
                self._prune()


_guard = threading.Lock()
_registries: dict[str, Registry] = {}


def for_home(home: Path | None = None) -> Registry:
    key = hermes_home_key(get_hermes_home() if home is None else home)
    previous = _registries.get(key)
    if previous is not None and previous.pid != os.getpid():
        raise ValueError('Secret command denied')
    with _guard:
        return _registries.setdefault(key, Registry())


def profile_mutation(function):
    """Fence a profile's access mutation before it opens a write transaction."""
    @wraps(function)
    def mutate(*args, **kwargs):
        with for_home().revoking():
            return function(*args, **kwargs)
    return mutate


def all_registries() -> tuple[Registry, ...]:
    with _guard:
        return tuple(_registries.values())
