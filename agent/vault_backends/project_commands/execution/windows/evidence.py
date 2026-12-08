"""Pure evidence contracts; no accounting-only completion fallback."""

from dataclasses import dataclass


@dataclass
class Member:
    handle: int
    tid: int
    startup: bool = False
    startup_refused: bool = False
    ntdll_base: int = 0
    exit_continued: bool = False
    signaled: bool = False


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


def exception_status(member: Member, code: int, first: bool, tid: int) -> int:
    # Explicit creation-phase policy, NOT an exported DbgBreakPoint-address rule.
    # It is limited to trusted same-architecture native startup before DLL init;
    # debugger-sensitive software is unsupported. A refused gate never reopens.
    unused = not member.startup and not member.startup_refused
    if unused and code == 0x80000003 and first and tid == member.tid and member.ntdll_base:
        member.startup = True
        return 0x10002
    if unused:
        member.startup_refused = True
    return 0x80010001
