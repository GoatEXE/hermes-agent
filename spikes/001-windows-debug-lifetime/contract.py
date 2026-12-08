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


def case_outcome_matches(case, root_exit, forward_first, forward_second):
    expected = {"root": 23, "bash": 23, "deny": 1, "short": 1, "late": 1,
                "outstanding": 1, "exception": 94, "breakpoint": 0x80000003}
    # ctypes handles custom SEH as a Python exception, but deliberately lets
    # EXCEPTION_BREAKPOINT continue searching for an application/native handler.
    second_chance = {"exception": forward_second == 0, "breakpoint": forward_second >= 1}
    forwarded = case not in second_chance or forward_first >= 1 and second_chance[case]
    return root_exit == expected[case] and forwarded


StartupPolicy = Literal["exact-export", "fixture-creation"]
STARTUP_POLICIES: tuple[StartupPolicy, ...] = ("exact-export", "fixture-creation")


def exception_status(code, first_chance, initial_thread, unused_startup, exact_site,
                     startup_policy: StartupPolicy = "exact-export",
                     trusted_ntdll_identified: bool = False):
    recognized = (exact_site if startup_policy == "exact-export"
                  else trusted_ntdll_identified if startup_policy == "fixture-creation" else False)
    if code == 0x80000003 and first_chance and initial_thread and unused_startup and recognized:
        return 0x10002
    return 0x80010001
