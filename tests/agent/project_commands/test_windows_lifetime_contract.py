"""Host-independent evidence contracts; native events are tested on Windows."""

from dataclasses import replace
import json

from agent.vault_backends.project_commands.execution.windows.evidence import Evidence, Member, confirmed, exception_status
from tests.agent.project_commands.test_windows_execution import _exception_stderr_diagnostic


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


def test_exception_stderr_diagnostic_is_payload_free():
    sentinel = 'fixture-private-stderr-sentinel'
    cases = [
        ('', 'none', False),
        ('RuntimeError', 'runtime_error', False),
        ('ValueError:\r\n', 'value_error', False),
        (f'SyntaxError:{sentinel} unicodeescape\r\n', 'syntax_error', True),
        (f'SyntaxError: {sentinel} (unicodeescape) codec failed\n', 'syntax_error', True),
        (f'  SyntaxError: {sentinel} unicodeescape\n', 'other', False),
        (f'prefix SyntaxError: {sentinel} unicodeescape\n', 'other', False),
        (f'UnknownError: {sentinel} unicodeescape\n', 'other', False),
        (f'ValueError: {sentinel}\n', 'value_error', False),
        (f'unicodeescape {sentinel}\nTypeError: fixed\n', 'type_error', False),
        ('SyntaxError: first\nValueError: final\n', 'value_error', False),
    ]
    for stderr, category, unicodeescape in cases:
        diagnostic = _exception_stderr_diagnostic(stderr)
        matches = diagnostic == {
            'stderr_exception': category, 'stderr_unicodeescape': unicodeescape,
        }
        assert matches
        assert sentinel not in json.dumps(diagnostic)
