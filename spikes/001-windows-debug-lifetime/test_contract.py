"""Portable decision tests, NOT WinAPI simulation or native evidence."""
from dataclasses import asdict, replace
import itertools
import json

import contract
from contract import Evidence, confirmed


def test_startup_diagnostic_has_only_allowlisted_class_and_boolean_gates():
    fields = {"code_class", "first_chance", "initial_thread", "trusted_ntdll_identified",
              "exact_export_site", "startup_already_seen", "site_relation"}
    for code, expected in ((0x80000003, "breakpoint"), (0x4000001F, "wow64_breakpoint"),
                           (0xE0424242, "other"), (0, "other"), (-1, "other")):
        for gates in itertools.product((False, True), repeat=5):
            snapshot = contract.first_startup_exception(None, code, *gates)
            payload = json.loads(json.dumps(asdict(snapshot)))
            assert set(payload) == fields
            assert payload.pop("code_class") == expected
            assert payload.pop("site_relation") in {
                "exact_export", "next_byte", "other", "unidentified"}
            assert all(type(value) is bool for value in payload.values())
            assert tuple(payload.values()) == gates


def test_first_startup_diagnostic_is_never_overwritten():
    first = contract.first_startup_exception(None, 0xE0424242, True, False, False, False, False)
    later = contract.first_startup_exception(first, 0x80000003, False, True, True, True, True)
    assert later is first


def test_startup_site_relation_is_fixed_and_only_uses_supplied_gates():
    for identified, exact, next_byte in itertools.product((False, True), repeat=3):
        snapshot = contract.first_startup_exception(
            None, 0x80000003, True, True, identified, exact, False, next_byte)
        expected = ("unidentified" if not identified else "exact_export" if exact
                    else "next_byte" if next_byte else "other")
        assert asdict(snapshot)["site_relation"] == expected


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


def test_custom_exception_is_handled_by_ctypes_not_a_second_chance_exit():
    assert contract.case_outcome_matches("exception", 94, 1, 0)
    for exit_code, first, second in ((0xE0424242, 1, 1), (94, 0, 0), (94, 1, 1), (92, 1, 0)):
        assert not contract.case_outcome_matches("exception", exit_code, first, second)


def test_explicit_breakpoint_still_requires_native_exit_and_both_chances():
    assert contract.case_outcome_matches("breakpoint", 0x80000003, 1, 1)
    for exit_code, first, second in ((94, 1, 0), (0x80000003, 0, 1), (0x80000003, 1, 0)):
        assert not contract.case_outcome_matches("breakpoint", exit_code, first, second)


def test_fixture_creation_accepts_trusted_initial_breakpoint_at_other_site():
    assert contract.exception_status(
        0x80000003, True, True, True, False,
        startup_policy="fixture-creation", trusted_ntdll_identified=True) == 0x10002
    assert contract.exception_status(0x80000003, True, True, True, False) == 0x80010001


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
