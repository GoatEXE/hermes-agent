"""Host-independent evidence contracts; native events are tested on Windows."""

from dataclasses import replace

from agent.vault_backends.project_commands.execution.windows.evidence import Evidence, Member, confirmed, exception_status


def test_cleanup_requires_every_lifetime_handle_exit_continued_and_native_signaled():
    evidence = Evidence(total=3, retained=3, continued=3, signaled=3, active=0,
                        outstanding=False, root_reaped=True, errors=False)
    assert confirmed(evidence)
    for field, value in {'total': 4, 'retained': 2, 'continued': 2, 'signaled': 2,
                         'active': 1, 'outstanding': True, 'root_reaped': False, 'errors': True}.items():
        assert not confirmed(replace(evidence, **{field: value}))


def test_creation_phase_breakpoint_is_once_and_all_later_exceptions_are_forwarded():
    member = Member(handle=1, tid=7, ntdll_base=100)
    assert exception_status(member, 0x80000003, True, 7) == 0x10002
    assert exception_status(member, 0x80000003, True, 7) == 0x80010001
    assert exception_status(member, 0xE0424242, True, 7) == 0x80010001
    assert exception_status(member, 0x80000003, False, 7) == 0x80010001


def test_unknown_startup_permanently_closes_creation_phase_gate():
    member = Member(handle=1, tid=7)
    assert exception_status(member, 0x80000003, True, 7) == 0x80010001
    member.ntdll_base = 100
    assert exception_status(member, 0x80000003, True, 7) == 0x80010001
    assert member.startup_refused
