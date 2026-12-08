"""Test-owned, payload-free observations of native and private-context cleanup.

No extra native queries, retained handles, cancellation, retries or changed results.
Only fixed labels, bounded counters and allowlisted primitive state reach reports.
"""

from collections import Counter
from functools import wraps
import json
import subprocess
import threading

import pytest


_PHASES = frozenset({
    'job_init', 'tracking', 'assign', 'receiver', 'receiver_stop', 'retain',
    'member_capture', 'member_wait', 'accounting', 'process_list', 'job_drain',
    'job_close', 'spawn', 'collect', 'runner_stop', 'runner_finish', 'lease_check',
    'OpenProcess', 'IsProcessInJob', 'WaitForSingleObject', 'CloseHandle',
    'GetQueuedCompletionStatus', 'PostQueuedCompletionStatus', 'TerminateJobObject',
    'QueryInformationJobObject', 'private_context_enter', 'private_context_exit',
    'WaitForDebugEvent', 'ContinueDebugEvent', 'DuplicateHandle', 'debug_prepare',
    'debug_capture', 'debug_dispatch', 'debug_sample', 'debug_loop', 'debug_resume', 'debug_stop',
})
_COUNTS = frozenset({
    'retained', 'active', 'total', 'listed', 'wait_members', 'leases',
    'done_leases', 'unsafe_leases', 'continued', 'signaled', 'create_events', 'exit_events',
})
_FLAGS = frozenset({
    'receiver_failed', 'receiver_stopped', 'drained',
    'cleanup_started', 'returncode_present', 'handle_closed', 'cleanup_confirmed', 'outstanding', 'owner_failed',
})
_ERRORS = (subprocess.TimeoutExpired, OSError, RuntimeError, AssertionError,
           ValueError, KeyboardInterrupt, SystemExit)
_WINERRORS = frozenset({0, 5, 6, 87, 109, 121, 232, 234, 258, 995})


class Diagnostics:
    def __init__(self):
        self._lock = threading.Lock()
        self._state = {}
        self._counts = Counter()
        self._first = None
        self._observer_failures = 0

    def observe(self, state):
        safe = {key: value for key, value in state.items()
                if ((key in _COUNTS and type(value) is int and 0 <= value <= 1_000_000)
                    or (key in _FLAGS and type(value) is bool))}
        with self._lock:
            self._state.update(safe)

    def count(self, phase, outcome):
        phase = phase if phase in _PHASES else 'other'
        outcome = outcome if outcome in {'entered', 'returned', 'raised', 'signaled',
                                         'timeout', 'failed', 'other', 'true', 'false'} else 'other'
        with self._lock:
            self._counts[f'{phase}:{outcome}'] += 1

    def failure(self, phase, error=None, *, api_outcome=None, winerror=None):
        phase = phase if phase in _PHASES else 'other'
        category = next((kind.__name__ for kind in _ERRORS if type(error) is kind), 'other')
        # This production exception has fixed semantics; never emit its payload.
        if type(error).__module__ == 'hermes_cli.local_runtime.processes' and type(error).__name__ == 'ProcessCleanupUnconfirmed':
            category = 'ProcessCleanupUnconfirmed'
        with self._lock:
            if self._first is None:
                self._first = {'phase': phase, 'error': category, 'state': dict(self._state)}
                if api_outcome is not None:
                    self._first['api_outcome'] = (api_outcome if api_outcome in {
                        'signaled', 'timeout', 'failed', 'other', 'true', 'false'} else 'other')
                if winerror is not None:
                    self._first['winerror'] = (winerror if type(winerror) is int
                                               and winerror in _WINERRORS else 'other')

    def _observe(self, observer, *args):
        if observer is None:
            return
        try:
            observer(*args)
        except Exception:
            # An instrumentation bug must not replace an actual return or exception.
            with self._lock:
                self._observer_failures += 1

    def wrap(self, phase, real, *, before=None, after=None):
        @wraps(real)
        def observed(*args, **kwargs):
            self.count(phase, 'entered')
            self._observe(before, args, kwargs)
            try:
                result = real(*args, **kwargs)
            except BaseException as error:
                self._observe(after, args, kwargs, None)
                self.count(phase, 'raised')
                self.failure(phase, error)
                raise
            self._observe(after, args, kwargs, result)
            self.count(phase, 'returned')
            return result
        return observed

    def wrap_context(self, real):
        @wraps(real)
        def observed(*args, **kwargs):
            return _ObservedContext(real(*args, **kwargs), self)
        return observed

    def native_result(self, name, result, error):
        """Observe existing API outcomes, not handles or pointed-to identities."""
        if name not in {'OpenProcess', 'IsProcessInJob', 'WaitForSingleObject', 'CloseHandle',
                        'GetQueuedCompletionStatus', 'PostQueuedCompletionStatus',
                        'TerminateJobObject', 'QueryInformationJobObject', 'WaitForDebugEvent',
                        'ContinueDebugEvent', 'DuplicateHandle'}:
            name = 'other'
        if name == 'WaitForSingleObject':
            outcome = {0: 'signaled', 258: 'timeout', 0xFFFFFFFF: 'failed'}.get(result, 'other')
            failed = result not in (0, 258)
        else:
            outcome = 'true' if result else 'false'
            failed = not result
            if ((name == 'GetQueuedCompletionStatus' and error == 258
                 or name == 'WaitForDebugEvent' and error in (121, 258)) and not result):
                outcome, failed = 'timeout', False
            if name == 'QueryInformationJobObject':
                # ERROR_MORE_DATA is a normal process-list resize, not a barrier failure.
                failed = not result and error != 234
        self.count(name, outcome)
        api_failed = (result == 0xFFFFFFFF if name == 'WaitForSingleObject' else not result)
        if api_failed:
            category = str(error) if type(error) is int and error in _WINERRORS else 'other'
            with self._lock:
                self._counts[f'{name}:winerror:{category}'] += 1
        if failed:
            self.failure(name, api_outcome=outcome, winerror=error if api_failed else None)

    def snapshot(self):
        with self._lock:
            return {'first_failure': None if self._first is None else {
                        **self._first, 'state': dict(self._first['state'])},
                    'state': dict(self._state), 'counts': dict(self._counts),
                    'observer_failures': self._observer_failures}

    def render(self):
        return json.dumps(self.snapshot(), sort_keys=True)


class _ObservedContext:
    def __init__(self, context, diagnostics):
        self._context = context
        self._diagnostics = diagnostics

    def __enter__(self):
        return self._diagnostics.wrap('private_context_enter', self._context.__enter__)()

    def __exit__(self, kind, error, traceback):
        diagnostics = self._diagnostics
        diagnostics.count('private_context_exit', 'entered')
        try:
            result = self._context.__exit__(kind, error, traceback)
        except BaseException as raised:
            diagnostics.count('private_context_exit', 'raised')
            # A context may re-raise the body's exact exception without a cleanup failure.
            if raised is not error:
                diagnostics.failure('private_context_exit', raised)
            raise
        diagnostics.count('private_context_exit', 'returned')
        return result


class FailureReports:
    def __init__(self):
        self.entries = {}

    def pytest_sessionfinish(self, session, exitstatus):
        session.config.pluginmanager.unregister(self)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        report = outcome.get_result()
        diagnostics = self.entries.get(item.nodeid)
        if report.failed and diagnostics is not None:
            report.sections.append(('Native cleanup diagnostics (sanitized)', diagnostics.render()))


def _job_state(job, diagnostics):
    diagnostics.observe({'drained': job._drained, 'cleanup_started': job._cleanup_started})
    tracker = job._lifetime
    if tracker is not None:
        diagnostics.observe({'retained': len(tracker.handles), 'receiver_failed': tracker.failed,
                             'receiver_stopped': tracker.stopped.is_set()})


def _runner_state(runner, diagnostics):
    diagnostics.observe({'cleanup_confirmed': runner.cleanup_confirmed})
    if runner.process is not None:
        diagnostics.observe({'returncode_present': runner.process.returncode is not None,
                             'handle_closed': runner.process._handle.closed})
    if runner.job is not None:
        _job_state(runner.job, diagnostics)


def _native_api(api, diagnostics):
    import ctypes

    for name in ('OpenProcess', 'IsProcessInJob', 'WaitForSingleObject', 'CloseHandle',
                 'GetQueuedCompletionStatus', 'PostQueuedCompletionStatus',
                 'TerminateJobObject', 'QueryInformationJobObject', 'WaitForDebugEvent',
                 'ContinueDebugEvent', 'DuplicateHandle'):
        real = getattr(api, name)

        def observed(*args, _real=real, _name=name):
            result = _real(*args)
            error = ctypes.get_last_error()
            try:
                diagnostics._observe(diagnostics.native_result, _name, result, error)
            finally:
                # The real caller must see the real API's thread-local last error.
                ctypes.set_last_error(error)
            return result

        setattr(api, name, observed)


def install(monkeypatch, diagnostics):
    """Call only on native Windows; wrap real collaborators without OS emulation."""
    from agent.vault_backends.project_commands import leases
    from agent.vault_backends.project_commands.execution import orchestrator
    from agent.vault_backends.project_commands.execution.windows import WindowsRunner
    from hermes_cli.local_runtime import processes

    monkeypatch.setattr(orchestrator, '_private_directory',
                        diagnostics.wrap_context(orchestrator._private_directory))
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor
    from agent.vault_backends.project_commands.execution.windows.events import Events

    def prepared(args, kwargs, result):
        owner = args[0]
        if owner.k is not None:
            _native_api(owner.k, diagnostics)

    monkeypatch.setattr(Supervisor, 'prepare', diagnostics.wrap('debug_prepare', Supervisor.prepare, after=prepared))

    def owner_state(owner):
        e = owner.evidence
        diagnostics.observe({'retained': e.retained, 'active': e.active, 'total': e.total,
                             'continued': e.continued, 'signaled': e.signaled,
                             'outstanding': owner.events.outstanding, 'owner_failed': owner.failed,
                             'create_events': owner.events.counts[3], 'exit_events': owner.events.counts[5]})

    def owner_after(args, kwargs, result):
        owner_state(args[0])

    def event_after(args, kwargs, result):
        owner_state(args[0].owner)

    for method, phase in (('capture', 'debug_capture'), ('dispatch', 'debug_dispatch')):
        monkeypatch.setattr(Events, method, diagnostics.wrap(
            phase, getattr(Events, method), after=event_after))
    for method, phase in (('sample', 'debug_sample'), ('loop', 'debug_loop'),
                          ('resume_root', 'debug_resume'), ('stop_tree', 'debug_stop')):
        monkeypatch.setattr(Supervisor, method, diagnostics.wrap(
            phase, getattr(Supervisor, method), after=owner_after))

    def job_after(args, kwargs, result):
        _job_state(args[0], diagnostics)

    def accounting_after(args, kwargs, result):
        job_after(args, kwargs, result)
        if result is not None:
            diagnostics.observe({'active': result.ActiveProcesses, 'total': result.TotalProcesses})

    for method, phase, after in (
        ('assign', 'assign', job_after), ('_accounting', 'accounting', accounting_after),
        ('close', 'job_close', job_after),
    ):
        monkeypatch.setattr(processes._WindowsJob, method, diagnostics.wrap(
            phase, getattr(processes._WindowsJob, method), after=after))

    def runner_before(args, kwargs):
        _runner_state(args[0], diagnostics)

    def runner_after(args, kwargs, result):
        _runner_state(args[0], diagnostics)

    for method, phase in (('spawn', 'spawn'), ('collect', 'collect'),
                          ('_stop', 'runner_stop'), ('finish', 'runner_finish')):
        monkeypatch.setattr(WindowsRunner, method, diagnostics.wrap(
            phase, getattr(WindowsRunner, method), before=runner_before, after=runner_after))

    def leases_before(args, kwargs):
        entries = args[0]
        diagnostics.observe({'leases': len(entries),
                             'done_leases': sum(entry.done.is_set() for entry in entries),
                             'unsafe_leases': sum(not entry.cleanup_confirmed for entry in entries)})

    monkeypatch.setattr(leases.Registry, '_check_cleanup', staticmethod(diagnostics.wrap(
        'lease_check', leases.Registry._check_cleanup, before=leases_before)))