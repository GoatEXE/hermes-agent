"""Pure acceptance predicate; native evidence must be supplied by the pump."""
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class StartupException:
    code_class: Literal["breakpoint", "wow64_breakpoint", "other"]
    first_chance: bool
    initial_thread: bool
    trusted_ntdll_identified: bool
    exact_export_site: bool
    startup_already_seen: bool
    site_relation: Literal["exact_export", "next_byte", "other", "unidentified"]


def first_startup_exception(previous: StartupException | None, code: int, first_chance: bool,
                            initial_thread: bool, trusted_ntdll_identified: bool,
                            exact_export_site: bool, startup_already_seen: bool,
                            at_export_next_byte: bool = False) -> StartupException:
    if previous is not None:
        return previous
    classes: dict[int, Literal["breakpoint", "wow64_breakpoint", "other"]] = {
        0x80000003: "breakpoint", 0x4000001F: "wow64_breakpoint"}
    relation: Literal["exact_export", "next_byte", "other", "unidentified"] = (
        "unidentified" if not trusted_ntdll_identified else "exact_export" if exact_export_site
        else "next_byte" if at_export_next_byte else "other")
    return StartupException(classes.get(code, "other"), bool(first_chance), bool(initial_thread),
                            bool(trusted_ntdll_identified), bool(exact_export_site),
                            bool(startup_already_seen), relation)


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
