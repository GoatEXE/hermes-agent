"""Portable exception decisions only: no Windows calls or native lifecycle proof."""
import itertools

import pytest

import contract
from native import DebugEvent, Member, Pump


def exception(pid=1, tid=2, code=0x80000003, first=True, address=123):
    event = DebugEvent()
    event.pid, event.tid = pid, tid
    event.data.exception.record.code = code
    event.data.exception.record.address = address
    event.data.exception.first = first
    return event


def test_fixture_creation_requires_every_gate_even_at_exact_site():
    for code in (0x80000003, 0x4000001F, 0xE0424242):
        for first, initial, pending, trusted, exact in itertools.product((False, True), repeat=5):
            status = contract.exception_status(
                code, first, initial, pending, exact,
                startup_policy="fixture-creation", trusted_ntdll_identified=trusted)
            accepted = code == 0x80000003 and first and initial and pending and trusted
            assert status == (0x10002 if accepted else 0x80010001)


def test_fixture_policy_consumes_only_one_breakpoint_per_observed_process(tmp_path):
    pump = Pump("root", tmp_path, [], {}, startup_policy="fixture-creation")
    pump.startup_rva = 50
    pump.members = {pid: Member(0, 2, ntdll_base=1000) for pid in (1, 3)}
    for pid in pump.members:
        assert pump.exception(exception(pid=pid)) == 0x10002
        assert pump.members[pid].startup
        for code, first in itertools.product((0x80000003, 0x4000001F, 0xE0424242), (True, False)):
            assert pump.exception(exception(pid=pid, code=code, first=first)) == 0x80010001
    assert not pump.errors
    assert pump.first_unknown_startup is None


@pytest.mark.parametrize("gap", ("unobserved", "code", "wow64", "chance", "thread", "module"))
def test_fixture_policy_refuses_gate_gap_and_never_rearms(tmp_path, gap):
    pump = Pump("root", tmp_path, [], {}, startup_policy="fixture-creation")
    pump.startup_rva = 50
    member = Member(0, 2, ntdll_base=0 if gap == "module" else 1000)
    pump.members = {} if gap == "unobserved" else {1: member}
    event = exception(code={"code": 0xE0424242, "wow64": 0x4000001F}.get(gap, 0x80000003),
                      first=gap != "chance", tid=4 if gap == "thread" else 2)
    assert pump.exception(event) == 0x80010001
    assert not member.startup
    if gap == "unobserved":
        return
    assert pump.errors == {"startup_exception"}
    diagnostic = pump.first_unknown_startup
    member.ntdll_base = 1000
    # Even a later exact-export breakpoint cannot recover an earlier refusal.
    assert pump.exception(exception(address=1050)) == 0x80010001
    assert not member.startup
    assert pump.first_unknown_startup is diagnostic


def test_pump_default_preserves_exact_export_requirement(tmp_path):
    pump = Pump("root", tmp_path, [], {})
    pump.startup_rva = 50
    pump.members = {1: Member(0, 2, ntdll_base=1000)}
    assert pump.exception(exception()) == 0x80010001
    assert pump.errors == {"startup_exception"}
    assert not pump.members[1].startup
    assert pump.first_unknown_startup is not None
    assert pump.first_unknown_startup.site_relation == "other"
