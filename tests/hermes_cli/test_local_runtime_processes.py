"""Native containment tests; all processes and homes are disposable."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import psutil
import pytest

from tests.waiting import wait_until


_SCRIPT = r'''
import json, os, subprocess, sys, time
from pathlib import Path
import psutil
root = Path(sys.argv[1])
role = sys.argv[2]
def record(name):
    p = psutil.Process()
    target = root / (name + '.json')
    temp = target.with_suffix('.tmp')
    temp.write_text(json.dumps({'pid': p.pid, 'created': p.create_time()}))
    temp.replace(target)
record('router' if role == 'nested-router' else role)
if role == 'owner':
    from hermes_cli.local_runtime.processes import spawn_server
    proc, job = spawn_server([sys.executable, __file__, str(root), 'router'],
                             close_fds=False)
    (root / 'ready').write_text('ready')
    while not (root / 'stop').exists():
        time.sleep(.02)
    job.close()
    job.close()
    proc.wait(timeout=10)
    (root / 'closed').write_text('closed')
    while not (root / 'exit').exists():
        time.sleep(.02)
elif role in ('router', 'nested-router'):
    command = [sys.executable, __file__, str(root), 'grandchild']
    if role == 'nested-router':
        from hermes_cli.local_runtime.processes import spawn_server
        nested_proc, nested_job = spawn_server(command)
    else:
        subprocess.Popen(command)
    time.sleep(90)
else:
    time.sleep(90)
'''


def _wait(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(.03)
    return bool(predicate())


def _read(path):
    assert _wait(path.exists), f"missing child receipt: {path}"
    return json.loads(path.read_text())


def _alive(identity):
    if sys.platform == 'win32':
        return _windows_alive(identity)
    try:
        proc = psutil.Process(identity['pid'])
        if proc.create_time() != identity['created']:
            return False
        try:
            proc.wait(timeout=0)
            return False
        except psutil.TimeoutExpired:
            return True
    except psutil.NoSuchProcess:
        return False


def _windows_alive(identity):
    import ctypes
    from ctypes import wintypes

    api = _windows_barrier_probe_api()
    handle = api.OpenProcess(0x100000 | 0x1000, False, identity['pid'])
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:  # ERROR_INVALID_PARAMETER: this PID no longer exists.
            return False
        raise ctypes.WinError(error)
    try:
        # Query the pinned object itself: psutil can reject a terminated PID even
        # while this non-inheritable handle retains the same process incarnation.
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not api.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                   ctypes.byref(kernel), ctypes.byref(user)):
            raise ctypes.WinError(ctypes.get_last_error())
        ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
        # Match psutil 7.2.2 arch/windows/init.c::_to_unix_time exactly: subtract
        # in integer ticks, cast to double, THEN divide (no timestamp tolerance).
        created_time = float(ticks - 116444736000000000) / 10000000
        if created_time != identity['created']:
            return False
        result = api.WaitForSingleObject(handle, 0)
        if result == 0:  # WAIT_OBJECT_0: native completion, not PID disappearance.
            return False
        if result == 258:  # WAIT_TIMEOUT: still unsignaled at this instant.
            return True
        raise AssertionError(f'unknown native process wait outcome: {result}')
    finally:
        assert api.CloseHandle(handle), 'liveness oracle leaked its process handle'


def _kill(identity):
    if _alive(identity):
        proc = psutil.Process(identity['pid'])
        proc.kill()
        proc.wait(timeout=10)


@pytest.mark.platforms("windows")
def test_alive_uses_native_completion_while_terminated_process_handle_is_retained():
    from ctypes import wintypes
    import ctypes

    api = _windows_barrier_probe_api()
    proc = subprocess.Popen(
        [sys._base_executable, '-c', 'import threading; threading.Event().wait(90)'],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    retained = None
    try:
        identity = {'pid': proc.pid, 'created': psutil.Process(proc.pid).create_time()}
        retained = api.OpenProcess(0x100000 | 0x1000, False, proc.pid)
        assert retained, 'could not retain owned process lifetime'
        flags = wintypes.DWORD()
        assert api.GetHandleInformation(retained, ctypes.byref(flags))
        assert not flags.value & 1, 'retained process handle must not be inheritable'
        assert _alive(identity)
        assert not _alive(dict(identity, created=identity['created'] - 1))
        proc.terminate()
        proc.wait(timeout=10)  # Fixture readiness, before either zero-time oracle.
        assert api.WaitForSingleObject(retained, 0) == 0
        # A retained handle proves kernel completion independently of whether
        # psutil's PID-disappearance poll has settled; that timing is not a contract.
        assert not _alive(identity)
    finally:
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
        finally:
            try:
                if retained:
                    assert api.CloseHandle(retained), 'regression leaked its retained process handle'
            finally:
                proc._handle.Close()


@pytest.mark.platforms("windows")
@pytest.mark.parametrize('stop_mode', ['graceful', 'abrupt'])
@pytest.mark.parametrize('nested', [False, True])
def test_owner_exit_kills_router_tree_not_external(tmp_path, stop_mode, nested):
    script = tmp_path / 'disposable server.py'
    script.write_text(_SCRIPT)
    env = dict(os.environ, HERMES_HOME=str(tmp_path / 'home'),
               PYTHONPATH=str(Path(__file__).resolve().parents[2]))
    launchers = []
    outer_job = None
    with (tmp_path / 'children.log').open('w') as log:
        try:
            for role in ('control', 'owner'):
                cmd = [sys.executable, str(script), str(tmp_path), role]
                if nested and role == 'owner':
                    from hermes_cli.local_runtime.processes import spawn_server
                    launcher, outer_job = spawn_server(cmd, env=env, stdout=log, stderr=log)
                else:
                    launcher = subprocess.Popen(cmd, env=env, stdout=log, stderr=log)
                launchers.append(launcher)
            owner = _read(tmp_path / 'owner.json')
            router = _read(tmp_path / 'router.json')
            grandchild = _read(tmp_path / 'grandchild.json')
            control = _read(tmp_path / 'control.json')
            assert _wait((tmp_path / 'ready').exists)
            assert all(_alive(i) for i in (owner, router, grandchild, control))
            print('disposable identities:', stop_mode, owner, router, grandchild, control)
            if stop_mode == 'graceful':
                (tmp_path / 'stop').write_text('stop')
                assert _wait((tmp_path / 'closed').exists), 'close killed the owner itself'
                assert _alive(owner)
                assert _wait(lambda: not _alive(router) and not _alive(grandchild))
                assert _alive(control)
                (tmp_path / 'exit').write_text('exit')
            else:
                _kill(owner)  # The venv launcher is not necessarily the owner.
            assert _wait(lambda: not _alive(owner))
            assert _wait(lambda: not _alive(router) and not _alive(grandchild)), (
                'uncontained router/grandchild survived owner exit', router, grandchild)
            assert _alive(control), 'unrelated external control was terminated'
        finally:
            if outer_job is not None:
                outer_job.close()
            # Stop only identities/descendants created by this test, including red runs.
            descendants = []
            for launcher in launchers:
                try:
                    descendants.extend(psutil.Process(launcher.pid).children(recursive=True))
                except psutil.NoSuchProcess:
                    pass
            for path in tmp_path.glob('*.json'):
                _kill(json.loads(path.read_text()))
            for proc in reversed(descendants):
                _kill({'pid': proc.pid, 'created': proc.create_time()})
            for launcher in launchers:
                if launcher.poll() is None:
                    launcher.kill()
                launcher.wait(timeout=10)


@pytest.mark.platforms("windows")
@pytest.mark.parametrize('failure', ['assign', 'resume', 'popen', 'configure'])
@pytest.mark.parametrize('tracked', [False, True])
def test_failed_setup_never_runs_child_and_releases_handles(tmp_path, monkeypatch, failure, tracked):
    import ctypes
    from ctypes import wintypes
    import _winapi
    from hermes_cli.local_runtime import processes

    marker = tmp_path / 'child executed'
    jobs, children, handles = [], [], []
    primary_threads = {}
    primary_api = ctypes.WinDLL('kernel32', use_last_error=True)
    for name, args, result in (
        ('GetCurrentProcess', [], wintypes.HANDLE),
        ('DuplicateHandle', [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                             ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                             wintypes.BOOL, wintypes.DWORD], wintypes.BOOL),
        ('SuspendThread', [wintypes.HANDLE], wintypes.DWORD),
        ('ResumeThread', [wintypes.HANDLE], wintypes.DWORD),
        ('CloseHandle', [wintypes.HANDLE], wintypes.BOOL),
    ):
        fn = getattr(primary_api, name)
        fn.argtypes = args
        fn.restype = result
    real_create = _winapi.CreateProcess
    real_init = processes._WindowsJob.__init__
    real_assign = processes._WindowsJob.assign

    def observe_create(*args, **kwargs):
        result = real_create(*args, **kwargs)
        # Popen closes the original primary-thread handle before assign(). Keep
        # only a non-inheritable duplicate; never enumerate unrelated/AV threads.
        duplicate = wintypes.HANDLE()
        current = primary_api.GetCurrentProcess()
        ok = primary_api.DuplicateHandle(current, result[1], current, ctypes.byref(duplicate),
                                         0, False, 2)  # DUPLICATE_SAME_ACCESS
        error = 0 if ok else ctypes.get_last_error()
        primary_threads[result[2]] = (duplicate.value, error, args[5])
        return result

    monkeypatch.setattr(_winapi, 'CreateProcess', observe_create)

    def track_job(job):
        jobs.append(job)
        real_init(job)
        handles.append(job._handle)

    if failure == 'configure':
        real_dll = ctypes.WinDLL

        def failed_config_dll(*args, **kwargs):
            api = real_dll(*args, **kwargs)

            def fail_config(handle, *args):
                handles.append(handle)
                raise KeyboardInterrupt('injected cancellation configuring job')

            api.SetInformationJobObject = fail_config
            return api

        monkeypatch.setattr(ctypes, 'WinDLL', failed_config_dll)

    def assign(job, proc):
        children.append(proc)
        thread, duplicate_error, creationflags = primary_threads.pop(proc.pid)
        assert thread, ('DuplicateHandle failed', duplicate_error)
        try:
            # psutil's all-thread Waiting/Suspended snapshot is not the primary
            # thread's suspend count (psutil/arch/windows/proc.c). CREATE_SUSPENDED
            # promises the latter, not that every scheduler/AV thread is stopped.
            # Win32 SuspendThread returns the PREVIOUS count: zero must fail even
            # though this probe just suspended it. Restore only a positive count,
            # so the probe never starts an incorrectly unsuspended primary thread.
            # Microsoft: process-creation-flags; SuspendThread; ResumeThread.
            previous = primary_api.SuspendThread(thread)
            assert previous != 0xFFFFFFFF, ('SuspendThread failed', ctypes.get_last_error())
            assert previous > 0, ('primary thread was runnable before assignment',
                                  proc.pid, creationflags)
            assert primary_api.ResumeThread(thread) == previous + 1, 'probe changed suspension state'
            assert creationflags & 0x00000004  # Actual CreateProcess CREATE_SUSPENDED.
        finally:
            assert primary_api.CloseHandle(thread), 'probe leaked its primary-thread handle'
        assert not marker.exists()
        # Query the actual kernel object, not implementation source/constants.
        limits = processes._ExtendedLimits()
        query = job._api.QueryInformationJobObject
        query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                          wintypes.DWORD, ctypes.c_void_p]
        query.restype = wintypes.BOOL
        assert query(job._handle, 9, ctypes.byref(limits), ctypes.sizeof(limits), None)
        flags = limits.BasicLimitInformation.LimitFlags
        assert flags & 0x2000  # KILL_ON_JOB_CLOSE
        assert not flags & (0x800 | 0x1000)  # Neither breakaway limit.
        info = job._api.GetHandleInformation
        info.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        info.restype = wintypes.BOOL
        inherited = wintypes.DWORD()
        assert info(job._handle, ctypes.byref(inherited))
        assert not inherited.value & 1  # HANDLE_FLAG_INHERIT
        if failure == 'assign':
            # Exercise a real WinAPI rejection while the child is suspended.
            assert not job._api.AssignProcessToJobObject(job._handle, None)
            raise ctypes.WinError(ctypes.get_last_error())
        real_assign(job, proc)

    def fail_resume(self):
        raise KeyboardInterrupt('injected cancellation before resume')

    monkeypatch.setattr(processes._WindowsJob, '__init__', track_job)
    monkeypatch.setattr(processes._WindowsJob, 'assign', assign)
    monkeypatch.setattr(psutil.Process, 'resume', fail_resume)
    cmd = ([str(tmp_path / 'missing.exe')] if failure == 'popen' else
           [sys.executable, '-c', 'from pathlib import Path; import sys; '
            'Path(sys.argv[1]).write_text("ran")', str(marker)])
    try:
        with pytest.raises((OSError, KeyboardInterrupt)):
            processes.spawn_server(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, completion_barrier=tracked)
        assert not marker.exists()
        assert jobs and jobs[0]._handle is None
        if jobs[0]._lifetime is not None:
            assert not jobs[0]._lifetime.thread.is_alive()
            assert not jobs[0]._lifetime.handles and jobs[0]._lifetime.port is None
        for proc in children:
            assert proc.poll() is not None, 'failed setup left a live suspended child'
            assert all(stream.closed for stream in (proc.stdin, proc.stdout, proc.stderr))
            assert proc._handle.closed, 'failed setup leaked the Popen process handle'
        api = ctypes.WinDLL('kernel32', use_last_error=True)
        api.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        api.GetHandleInformation.restype = wintypes.BOOL
        for handle in handles:
            flags = wintypes.DWORD()
            assert not api.GetHandleInformation(handle, ctypes.byref(flags))
    finally:
        for thread, _, _ in primary_threads.values():
            if thread:
                assert primary_api.CloseHandle(thread), 'probe leaked its primary-thread handle'
        for proc in children:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
            proc._handle.Close()
        for job in jobs:
            job.close()


def _windows_barrier_probe_api():
    import ctypes
    from ctypes import wintypes

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    for name, args, result in (
        ("OpenProcess", [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        ("CloseHandle", [wintypes.HANDLE], wintypes.BOOL),
        ("GetHandleInformation", [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
        ("GetProcessTimes", [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4,
         wintypes.BOOL),
        ("IsProcessInJob", [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)],
         wintypes.BOOL),
        ("GetExitCodeProcess", [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
        ("WaitForSingleObject", [wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD),
    ):
        fn = getattr(api, name)
        fn.argtypes = args
        fn.restype = result
    return api


def _windows_process_probe(api, pid, job):
    import ctypes
    from ctypes import wintypes

    # Short-lived query handles must not themselves keep PIDs present across _alive().
    handle = api.OpenProcess(0x100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
    if not handle:
        return {"pid": pid, "open_error": ctypes.get_last_error()}
    try:
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        times_ok = api.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                       ctypes.byref(kernel), ctypes.byref(user))
        times_error = 0 if times_ok else ctypes.get_last_error()
        in_job = wintypes.BOOL()
        membership_ok = api.IsProcessInJob(handle, job._handle, ctypes.byref(in_job))
        membership_error = 0 if membership_ok else ctypes.get_last_error()
        exit_code = wintypes.DWORD()
        exit_ok = api.GetExitCodeProcess(handle, ctypes.byref(exit_code))
        exit_error = 0 if exit_ok else ctypes.get_last_error()
        wait_result = api.WaitForSingleObject(handle, 0)
        return {"pid": pid, "created_ticks": (created.dwHighDateTime << 32) | created.dwLowDateTime,
                "times_error": times_error, "in_job": bool(in_job.value),
                "membership_error": membership_error, "exit_code": exit_code.value,
                "exit_error": exit_error, "wait_result": wait_result,
                "wait_error": ctypes.get_last_error() if wait_result == 0xFFFFFFFF else 0}
    finally:
        assert api.CloseHandle(handle), "probe leaked its process query handle"


def _windows_job_probe(job):
    import ctypes
    from hermes_cli.local_runtime.processes import _Accounting

    accounting = _Accounting()
    ok = job._api.QueryInformationJobObject(
        job._handle, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None)
    return {"query_error": 0 if ok else ctypes.get_last_error(),
            "active": accounting.ActiveProcesses, "total": accounting.TotalProcesses}


@pytest.mark.platforms("windows")
@pytest.mark.parametrize("failure", ["membership", "wait"])
def test_job_cleanup_refusal_releases_member_handles(monkeypatch, failure):
    import ctypes
    from ctypes import wintypes
    from hermes_cli.local_runtime.processes import ProcessCleanupUnconfirmed, spawn_server

    proc, job = spawn_server([sys._base_executable, "-c", "import time; time.sleep(90)"])
    assert job is not None
    handles = []
    open_process = job._api.OpenProcess

    def track_handle(*args):
        handle = open_process(*args)
        if handle:
            handles.append(handle)
        return handle

    monkeypatch.setattr(job._api, "OpenProcess", track_handle)
    if failure == "membership":
        monkeypatch.setattr(job._api, "IsProcessInJob", lambda *args: False)
    else:
        monkeypatch.setattr(job._api, "WaitForSingleObject", lambda *args: 0xFFFFFFFF)
    try:
        with pytest.raises(ProcessCleanupUnconfirmed):
            job.terminate_and_wait(timeout=10)
        assert not job._drained
        assert handles
        info = job._api.GetHandleInformation
        info.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        info.restype = wintypes.BOOL
        for handle in handles:
            flags = wintypes.DWORD()
            assert not info(handle, ctypes.byref(flags)), "cleanup leaked a member handle"
        proc.wait(timeout=10)  # Capture/verification refusal still terminates the real job.
    finally:
        job.close()
        proc.wait(timeout=10)
        proc._handle.Close()


@pytest.mark.platforms("windows")
def test_job_cleanup_refuses_an_uncaptured_birth(monkeypatch):
    from hermes_cli.local_runtime.processes import ProcessCleanupUnconfirmed, spawn_server

    proc, job = spawn_server([sys._base_executable, "-c", "import time; time.sleep(90)"])
    assert job is not None
    children = []
    terminate = job._api.TerminateJobObject

    def terminate_after_birth(handle, exit_code):
        # A real additional job member arrives after the cleanup's last PID snapshot.
        # It cannot be covered by waiting on only that snapshot, even if accounting
        # already reads zero after termination. Do not acknowledge this unsafe race.
        child = subprocess.Popen([sys._base_executable, "-c", "pass"], creationflags=0x00000004)
        children.append(child)
        # Bypass our caller-side admission fence to model an OS-inherited birth.
        assert job._api.AssignProcessToJobObject(handle, int(child._handle))
        return terminate(handle, exit_code)

    monkeypatch.setattr(job._api, "TerminateJobObject", terminate_after_birth)
    try:
        with pytest.raises(ProcessCleanupUnconfirmed):
            job.terminate_and_wait(timeout=10)
        assert not job._drained
        monkeypatch.setattr(job._api, "TerminateJobObject", terminate)
        for child in [proc] + children:
            child.wait(timeout=10)
        with pytest.raises(ProcessCleanupUnconfirmed):
            job.terminate_and_wait(timeout=10)  # An empty retry cannot certify the missed birth.
    finally:
        job.close()
        for child in [proc] + children:
            if child.poll() is None:
                child.kill()  # Also clean up a suspended child if its assignment failed.
            child.wait(timeout=10)
            child._handle.Close()


@pytest.mark.platforms("windows")
@pytest.mark.parametrize('nested', [False, True])
@pytest.mark.parametrize('tracked', [False, True])
def test_terminate_and_wait_is_a_whole_job_completion_barrier(tmp_path, monkeypatch, nested, tracked):
    from hermes_cli.local_runtime.processes import ProcessCleanupUnconfirmed, spawn_server
    from tests.waiting import wait_until

    script = tmp_path / "job tree.py"
    script.write_text(_SCRIPT)
    identities = []
    proc, job = spawn_server([sys.executable, str(script), str(tmp_path),
                              'nested-router' if nested else 'router'],
                             completion_barrier=tracked,
                             env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2])),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_until(lambda: (tmp_path / "grandchild.json").exists(), timeout=10)
        identities = [_read(tmp_path / f"{name}.json") for name in ("router", "grandchild")]
        # Observe psutil's kernel wait separately from its subsequent PID-disappearance
        # poll. Do not add waits or retain diagnostic process handles across the barrier.
        from psutil import _pswindows

        api = _windows_barrier_probe_api()
        probe_pids = [proc.pid] + [identity["pid"] for identity in identities]
        before = [_windows_process_probe(api, pid, job) for pid in probe_pids]
        accounting_before = _windows_job_probe(job)
        kernel_waits = []
        real_wait = _pswindows.cext.proc_wait

        def observe_kernel_wait(pid, timeout):
            try:
                result = real_wait(pid, timeout)
            except (_pswindows.cext.TimeoutExpired, _pswindows.cext.TimeoutAbandoned) as exc:
                kernel_waits.append({"pid": pid, "timeout_ms": timeout,
                                     "outcome": type(exc).__name__})
                raise
            kernel_waits.append({"pid": pid, "timeout_ms": timeout, "exit_code": result})
            return result

        monkeypatch.setattr(_pswindows.cext, "proc_wait", observe_kernel_wait)
        try:
            job.terminate_and_wait(timeout=10)
            assert all(not _alive(identity) for identity in identities)
        except (AssertionError, ProcessCleanupUnconfirmed):
            # Extra post-termination syscalls run only after cleanup refused or the
            # unchanged immediate assertion failed, never as an eventual-wait oracle.
            print("[windows-job-barrier-probe]", json.dumps({
                "psutil_version": psutil.__version__, "receipts": identities,
                "launcher_pid": proc.pid, "before": before, "kernel_waits": kernel_waits,
                "accounting_before": accounting_before, "accounting_after": _windows_job_probe(job),
                "after": [_windows_process_probe(api, pid, job) for pid in probe_pids],
            }, sort_keys=True))
            raise
        proc.wait(timeout=5)
        job.terminate_and_wait(timeout=10)
    finally:
        job.close()
        for identity in identities:
            _kill(identity)
        proc.wait(timeout=10)


def test_barrier_refuses_historical_members_missing_before_first_snapshot(monkeypatch):
    """Accounting inactivity cannot stand in for an omitted native process wait."""
    import threading
    from types import SimpleNamespace
    from hermes_cli.local_runtime.processes import _WindowsJob, ProcessCleanupUnconfirmed

    job = object.__new__(_WindowsJob)
    job._lock = threading.Lock()
    job._drained = job._cleanup_started = False
    job._lifetime = None
    job._handle = 99
    killed, waited = [], []
    job._api = SimpleNamespace(TerminateJobObject=lambda *args: killed.append(args) or True,
                               CloseHandle=lambda *args: True,
                               WaitForSingleObject=lambda handle, ms: waited.append(handle) or 0)
    monkeypatch.setattr(job, '_accounting', lambda: SimpleNamespace(
        TotalProcesses=2, ActiveProcesses=0 if killed else 1))
    monkeypatch.setattr(job, '_process_ids', lambda deadline: (101,))
    monkeypatch.setattr(job, '_retain_member', lambda pid, handles: handles.setdefault(pid, pid))
    with pytest.raises(ProcessCleanupUnconfirmed):
        job.terminate_and_wait(timeout=0.1)
    assert killed
    assert not job._drained


@pytest.mark.parametrize('wait_result', [0, 258])
@pytest.mark.parametrize('missing_notification', [False, True])
def test_lifetime_barrier_waits_inactive_members_not_only_current_snapshot(
        monkeypatch, wait_result, missing_notification):
    import threading
    from types import SimpleNamespace
    from hermes_cli.local_runtime.processes import _WindowsJob, _LifetimeMembers, ProcessCleanupUnconfirmed

    job = object.__new__(_WindowsJob)
    job._lock = threading.Lock()
    job._drained = job._cleanup_started = False
    job._handle = 99
    tracker = object.__new__(_LifetimeMembers)
    tracker.job = job
    tracker.handles = {101: 1001, 102: 1002}
    if missing_notification:
        del tracker.handles[102]
    tracker.guard = threading.Condition()
    tracker.failed = False
    tracker.stopped = threading.Event()
    tracker.thread = tracker.port = None
    job._lifetime = tracker
    killed, waited, closed = [], [], []

    def wait(handle, ms):
        waited.append(handle)
        return wait_result if handle == 1002 else 0

    job._api = SimpleNamespace(TerminateJobObject=lambda *args: killed.append(args) or True,
                               CloseHandle=lambda handle: closed.append(handle) or True,
                               WaitForSingleObject=wait)
    monkeypatch.setattr(job, '_accounting', lambda: SimpleNamespace(
        TotalProcesses=2, ActiveProcesses=0 if killed else 1))
    monkeypatch.setattr(job, '_process_ids', lambda deadline: (101,))
    if wait_result or missing_notification:
        with pytest.raises(ProcessCleanupUnconfirmed):
            job.terminate_and_wait(timeout=0.1)
        with pytest.raises(ProcessCleanupUnconfirmed):
            job.terminate_and_wait()  # No empty retry acknowledges the missing native completion.
    else:
        job.terminate_and_wait()
        job.terminate_and_wait()
    assert killed
    assert job._drained == (wait_result == 0 and not missing_notification)
    assert waited == ([] if missing_notification else [1001, 1002])
    assert closed == ([1001] if missing_notification else [1001, 1002])
    assert not tracker.handles and tracker.stopped.is_set()


@pytest.mark.platforms('windows')
@pytest.mark.parametrize('tracked', [False, True])
def test_historical_terminated_member_requires_lifetime_proof(monkeypatch, tracked):
    from hermes_cli.local_runtime.processes import ProcessCleanupUnconfirmed, spawn_server

    root, job = spawn_server([sys._base_executable, '-c', 'import threading; threading.Event().wait(90)'],
                             completion_barrier=tracked)
    child = subprocess.Popen([sys._base_executable, '-c', 'pass'], creationflags=0x00000004)
    waits = []
    try:
        # Synchronous suspended admission makes this deterministic: the historical
        # member is retained before external termination, not discovered by polling.
        job.assign(child)
        child.kill()
        child.wait(timeout=10)
        # Process signaling and job accounting update independently. Establish the
        # historical-member fixture before testing the immediate cleanup barrier.
        assert wait_until(lambda: _windows_job_probe(job)['active'] == 1, timeout=10)
        before = _windows_job_probe(job)
        assert before['total'] == 2 and before['active'] == 1
        original_wait = job._api.WaitForSingleObject

        def observe_wait(handle, milliseconds):
            waits.append(handle)
            return original_wait(handle, milliseconds)

        monkeypatch.setattr(job._api, 'WaitForSingleObject', observe_wait)
        if tracked:
            historical_handle = job._lifetime.handles[child.pid]
            job.terminate_and_wait(timeout=10)
            assert historical_handle in waits
            assert job._drained
            assert not job._lifetime.thread.is_alive()
            # No eventual wait substitutes for the tracked completion barrier.
            assert root.poll() is not None and child.poll() is not None
        else:
            with pytest.raises(ProcessCleanupUnconfirmed):
                job.terminate_and_wait(timeout=0.1)
            assert not job._drained
            root.wait(timeout=10)  # Refusal still requests kill, not a success acknowledgment.
    finally:
        job.close()
        for proc in (child, root):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            proc._handle.Close()


@pytest.mark.platforms('windows')
def test_completion_tracking_retains_a_normally_completed_root():
    from hermes_cli.local_runtime.processes import spawn_server

    proc, job = spawn_server([sys._base_executable, '-c', 'pass'], completion_barrier=True)
    try:
        assert proc.wait(timeout=10) == 0  # capture.collect also polls root completion first.
        job.terminate_and_wait(timeout=10)
        assert job._drained
        assert job._lifetime.stopped.is_set() and not job._lifetime.thread.is_alive()
        assert not job._lifetime.handles and job._lifetime.port is None
    finally:
        job.close()
        proc.wait(timeout=10)
        proc._handle.Close()


@pytest.mark.parametrize('failure', [None, 'membership', 'capacity'])
def test_completion_receiver_pins_members_is_bounded_and_joins(failure):
    """Exercise the real receiver thread against an explicit native-API collaborator."""
    import queue
    import threading
    from types import SimpleNamespace
    from hermes_cli.local_runtime.processes import _WindowsJob, _LifetimeMembers

    messages = queue.Queue()
    captured = threading.Event()
    closed, killed = [], []
    job = object.__new__(_WindowsJob)
    job._handle = 99
    job._lock = threading.Lock()

    def receive(port, message, key, pid, milliseconds):
        item = messages.get(timeout=2)
        message._obj.value, key._obj.value, pid._obj.value = item
        return True

    def post(port, message, key, pid):
        messages.put((message, key, pid))
        return True

    def membership(handle, owner, member):
        member._obj.value = failure != 'membership'
        captured.set()
        return True

    job._api = SimpleNamespace(
        CreateIoCompletionPort=lambda *args: 77,
        SetInformationJobObject=lambda *args: True,
        GetQueuedCompletionStatus=receive,
        PostQueuedCompletionStatus=post,
        OpenProcess=lambda *args: 2020,
        IsProcessInJob=membership,
        TerminateJobObject=lambda *args: killed.append(args) or True,
        CloseHandle=lambda handle: closed.append(handle) or True)
    tracker = _LifetimeMembers(job)
    job._lifetime = tracker
    if failure == 'capacity':
        with tracker.guard:
            tracker.handles.update({pid: pid for pid in range(4096)})
    messages.put((6, 1, 5000))
    try:
        if failure:
            tracker.thread.join(timeout=2)
            assert not tracker.thread.is_alive()
            assert tracker.failed and killed
        else:
            assert captured.wait(timeout=2)
            with tracker.guard:
                assert tracker.handles == {5000: 2020}
                assert not tracker.failed
        job.close()  # stop/join never holds the receiver guard or deadlocks job._lock.
        assert not tracker.thread.is_alive() and tracker.port is None
        assert not tracker.handles and job._handle is None
        assert 77 in closed and 99 in closed
        if failure != 'capacity':
            assert 2020 in closed
    finally:
        job.close()
