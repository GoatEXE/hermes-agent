"""Native fault contracts on real owned Bash/Popen lifetimes, not emulated WinAPI.

Continue/close report failures perform the real operation first: intentionally
stranding a debug event or leaking a retained handle is not a safe test oracle.
These cases prove refusal of a failed report, not recovery from a stuck kernel.
"""

from contextlib import nullcontext
import ctypes as C
import time

import pytest

from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

pytestmark = pytest.mark.platforms("windows")


class _Fault:
    """One-shot failures; every non-target call uses the original native API."""

    def __init__(self, name):
        self.name = name
        self.triggered = []
        self.real_reports = []
        self.native = {}
        self.owners = []
        self.runners = []
        self.closes = []
        self.job_closes = []
        self.snapshots = []
        self.diagnostics = Diagnostics()

    def failed(self):
        self.triggered.append(self.name)
        C.set_last_error(5)
        return 0xFFFFFFFF if self.name == 'member_wait' else False

    def targets(self, owner, name, args):
        if self.triggered:
            return False
        targets = {
            'duplicate': name == 'DuplicateHandle',
            'continue_report': name == 'ContinueDebugEvent' and owner.events.root_exit is not None,
            'member_wait': name == 'WaitForSingleObject' and any(
                m.handle == args[0] and m.exit_continued for m in owner.events.members.values()),
            'accounting': name == 'QueryInformationJobObject' and args[1] == 1,
            'close_report': name == 'CloseHandle' and any(
                m.handle == args[0] for m in owner.events.members.values()),
        }
        return targets.get(self.name, False)

    def prepare(self, owner, real):
        real(owner)
        self.owners.append(owner)
        for name in ('DuplicateHandle', 'ContinueDebugEvent', 'WaitForSingleObject',
                     'QueryInformationJobObject', 'CloseHandle', 'TerminateJobObject',
                     'GetExitCodeProcess'):
            self.native[name] = getattr(owner.k, name)
        for name in ('DuplicateHandle', 'ContinueDebugEvent', 'WaitForSingleObject',
                     'QueryInformationJobObject', 'CloseHandle', 'TerminateJobObject'):
            real_api = self.native[name]

            def invoke(*args, _name=name, _real=real_api):
                if self.targets(owner, _name, args):
                    if self.name in {'continue_report', 'close_report'}:
                        self.real_reports.append(bool(_real(*args)))
                    return self.failed()
                result = _real(*args)
                error = C.get_last_error()
                if _name == 'CloseHandle' and args[0] == owner.job._handle:
                    self.job_closes.append(bool(result))
                self.diagnostics.native_result(_name, result, error)
                C.set_last_error(error)
                return result

            setattr(owner.k, name, invoke)

    def snapshot(self, process):
        """Query the original native handle, never set Popen.returncode ourselves."""
        returncode = process.returncode
        if process._handle.closed:
            snapshot = (returncode, True, None, None)
        else:
            code = C.c_uint32()
            ok = self.native['GetExitCodeProcess'](int(process._handle), C.byref(code))
            wait = self.native['WaitForSingleObject'](int(process._handle), 0)
            snapshot = (returncode, False, wait, code.value if ok else None)
        self.snapshots.append(snapshot)
        return snapshot

    def created(self, owner, real, patch):
        real(owner)
        process = owner.process
        close = process._handle.Close

        def checked_close():
            if not process._handle.closed:
                self.closes.append(self.snapshot(process))
            return close()

        patch.setattr(process._handle, 'Close', checked_close)

    def dispatch(self, events, event, real):
        if (self.name == 'root_exit_mismatch' and not self.triggered
                and event.kind == 5 and event.pid == events.owner.process.pid):
            # Corrupt only the delivered EXIT report, not the real native status.
            event.data.exit_code ^= 1
            self.triggered.append(self.name)
        return real(events, event)

    def finish(self, runner, real):
        if runner not in self.runners:
            self.runners.append(runner)
        if runner.owner is not None and runner.owner.process is not None:
            self.snapshot(runner.owner.process)
        try:
            return real(runner)
        finally:
            if runner.owner is not None and runner.owner.process is not None:
                self.snapshot(runner.owner.process)

    def dispose(self):
        """Bounded fallback for our root only; no PID scans or unrelated kills."""
        for owner in self.owners:
            owner.stop.set()
            owner.authorize.set()
            process = owner.process
            if process is not None and not process._handle.closed:
                if self.native['WaitForSingleObject'](int(process._handle), 0) != 0:
                    owner.k.TerminateProcess(int(process._handle), 1)
            assert owner.done.wait(12), 'owned debug worker did not stop'
            if process is not None:
                if not process._handle.closed:
                    process.wait(timeout=5)
                    process._handle.Close()
                for pipe in (process.stdout, process.stderr):
                    if pipe is not None:
                        pipe.close()


@pytest.mark.parametrize('fault', [
    'duplicate', 'continue_report', 'member_wait', 'accounting',
    'close_report', 'root_exit_mismatch',
])
def test_native_fault_permanently_refuses_cleanup_and_output(tmp_path, monkeypatch, caplog, fault):
    from agent.vault_backends.project_commands.execution import execute
    from agent.vault_backends.project_commands.execution.windows.events import Events
    from agent.vault_backends.project_commands.execution.windows.runner import WindowsRunner
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor

    injected = _Fault(fault)
    prepare, create = Supervisor.prepare, Supervisor.create_root
    dispatch, finish = Events.dispatch, WindowsRunner.finish
    with monkeypatch.context() as patch:
        patch.setattr(Supervisor, 'prepare', lambda owner: injected.prepare(owner, prepare))
        patch.setattr(Supervisor, 'create_root', lambda owner: injected.created(owner, create, patch))
        patch.setattr(Events, 'dispatch', lambda events, event: injected.dispatch(events, event, dispatch))
        patch.setattr(WindowsRunner, 'finish', lambda runner: injected.finish(runner, finish))
        started = time.monotonic()
        try:
            # Shell builtins only: no test-owned descendant can escape fallback.
            result = execute('printf fixture-private-output; printf fixture-private-error >&2; exit 23',
                             tmp_path, {'TOKEN': 'fixture-private-delivery'}, 5,
                             admission=nullcontext, cancelled=lambda: False)
            assert time.monotonic() - started < 30
            assert injected.triggered == [fault]
            assert injected.real_reports == ([True] if fault in {'continue_report', 'close_report'} else [])
            assert result['_cleanup_confirmed'] is False
            assert result['output_withheld'] is True
            assert result['exit_code'] is None
            assert result['stdout'] == result['stderr'] == ''
            assert 'fixture-private' not in repr(result) + caplog.text
            assert len(injected.owners) == len(injected.runners) == 1
            owner, runner = injected.owners[0], injected.runners[0]
            assert owner.done.is_set() and owner.failed
            assert owner.cleanup_confirmed is False
            assert runner._cleanup_failed and not runner.cleanup_confirmed
            # Repeated finish must not turn the failed attempt into success, even
            # after native termination and all later one-shot API calls recover.
            repeated = time.monotonic()
            for _ in range(2):
                with pytest.raises(OSError, match='Secure command cleanup unconfirmed'):
                    runner.finish()
                assert runner.cleanup_confirmed is False
                assert owner.cleanup_confirmed is False
            assert time.monotonic() - repeated < 2
            process = owner.process
            assert process is not None
            if not process._handle.closed:
                # Eventual fixture disposal, not proof of successful cleanup.
                assert injected.native['WaitForSingleObject'](int(process._handle), 5_000) == 0
            else:
                assert injected.closes  # An observed real native wait preceded closure.
            for returncode, closed, wait, code in injected.snapshots:
                if returncode is None:
                    assert not closed
                elif not closed:
                    assert wait == 0 and code == returncode
            for returncode, closed, wait, code in injected.closes:
                assert not closed and wait == 0 and code == returncode and returncode is not None
            # Either explicit whole-Job termination or KILL_ON_JOB_CLOSE ran.
            counts = injected.diagnostics.snapshot()['counts']
            assert counts.get('TerminateJobObject:true', 0) or injected.job_closes == [True]
            if fault == 'root_exit_mismatch':
                assert process.returncode == 23 and owner.events.root_exit == 22
        finally:
            injected.dispose()
