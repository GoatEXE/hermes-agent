"""Pure acceptance predicate; native evidence must be supplied by the pump."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Evidence:
    total: int = 0
    retained: int = 0
    continued: int = 0
    signaled: int = 0
    active: int = 1
    outstanding: bool = True
    root_reaped: bool = False
    errors: bool = True


def confirmed(e: Evidence) -> bool:
    return (e.total > 0 and e.total == e.retained == e.continued == e.signaled
            and e.active == 0 and not e.outstanding and e.root_reaped and not e.errors)


def exception_status(code, first_chance, initial_thread, unused_startup, exact_site):
    if code == 0x80000003 and first_chance and initial_thread and unused_startup and exact_site:
        return 0x10002
    return 0x80010001
