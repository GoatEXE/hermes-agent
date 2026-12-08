"""Portable decision tests, NOT WinAPI simulation or native evidence."""
from dataclasses import replace

from contract import Evidence, confirmed


def complete():
    return Evidence(total=3, retained=3, continued=3, signaled=3, active=0,
                    outstanding=False, root_reaped=True, errors=False)


def test_complete_requires_every_native_proof():
    assert confirmed(complete())
    for field in ("retained", "continued", "signaled"):
        assert not confirmed(replace(complete(), **{field: 2}))
    for field in ("outstanding", "errors"):
        assert not confirmed(replace(complete(), **{field: True}))
    assert not confirmed(replace(complete(), root_reaped=False))
    assert not confirmed(replace(complete(), active=1))


def test_empty_and_missing_history_refuse():
    assert not confirmed(replace(complete(), total=0, retained=0, continued=0, signaled=0))
    assert not confirmed(replace(complete(), total=4))


def test_exception_status_handles_only_exact_once_startup_site():
    from contract import exception_status

    assert exception_status(0x80000003, True, True, True, True) == 0x10002
    for arguments in (
        (0xE0424242, True, True, True, True),
        (0x80000003, False, True, True, True),
        (0x80000003, True, False, True, True),
        (0x80000003, True, True, False, True),
        (0x80000003, True, True, True, False),
    ):
        assert exception_status(*arguments) == 0x80010001
