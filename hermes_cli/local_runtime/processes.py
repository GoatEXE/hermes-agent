"""Contain each managed router tree without adopting the owner process."""

from __future__ import annotations

from collections.abc import Mapping
import ctypes
from ctypes import wintypes
import subprocess
import sys
import threading
import time

import psutil


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _Accounting(ctypes.Structure):
    _fields_ = [(name, ctypes.c_longlong) for name in (
        "TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime",
    )] + [(name, wintypes.DWORD) for name in (
        "TotalPageFaultCount", "TotalProcesses", "ActiveProcesses", "TotalTerminatedProcesses",
    )]


class _ProcessIds(ctypes.Structure):
    _fields_ = [
        ("NumberOfAssignedProcesses", wintypes.DWORD),
        ("NumberOfProcessIdsInList", wintypes.DWORD),
        ("ProcessIdList", ctypes.c_size_t * 1),
    ]


class ProcessCleanupUnconfirmed(OSError):
    """A failed spawn could not establish that its child tree has stopped."""

    def __init__(self):
        super().__init__("Child process cleanup unconfirmed.")


class _CompletionPort(ctypes.Structure):
    _fields_ = [("CompletionKey", ctypes.c_void_p), ("CompletionPort", wintypes.HANDLE)]


class _LifetimeMembers:
    """Bounded, opt-in lifetime handle retention for short secret-bearing commands.

    The port is installed before assignment. NEW_PROCESS only prompts a verified
    handle capture: notifications are not a completion oracle (Microsoft explicitly
    does not guarantee all job notifications). TotalProcesses must independently
    match the retained identities before and after native waits. Never discard a
    historical handle merely because job accounting calls its process inactive.
    Retaining every handle until cleanup also prevents PID reuse within this run.

    References: Microsoft JOBOBJECT_ASSOCIATE_COMPLETION_PORT, Job Objects, and
    Terminating a Process (process objects signal only once termination completes).
    https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-jobobject_associate_completion_port
    https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information
    https://learn.microsoft.com/windows/win32/procthread/terminating-a-process
    """

    def __init__(self, job):
        self.job = job
        self.handles: dict[int, int] = {}
        self.guard = threading.Condition()
        self.failed = False
        self.stopped = threading.Event()
        self.thread = None
        self.port = job._api.CreateIoCompletionPort(ctypes.c_void_p(-1), None, 0, 1)
        if not self.port:
            raise ProcessCleanupUnconfirmed()
        try:
            info = _CompletionPort(1, self.port)
            if not job._api.SetInformationJobObject(
                    job._handle, 7, ctypes.byref(info), ctypes.sizeof(info)):
                raise ProcessCleanupUnconfirmed()
            # health: allow HX012 -- profile-neutral native handle receiver; no configuration, environment, secret or profile reads
            self.thread = threading.Thread(target=self._receive, name="command-job-members", daemon=True)
            self.thread.start()
        except BaseException:
            job._api.CloseHandle(self.port)
            self.port = None
            raise

    def retain(self, pid: int) -> None:
        # Caller owns guard. Keep an explicit lifetime cap, not an unbounded router
        # history; exceeding it cancels the job and can never acknowledge cleanup.
        if pid not in self.handles and len(self.handles) >= 4096:
            raise ProcessCleanupUnconfirmed()
        self.job._retain_member(pid, self.handles)

    def _receive(self) -> None:
        api = self.job._api
        try:
            while not self.stopped.is_set():
                message, key, pid = wintypes.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
                ok = api.GetQueuedCompletionStatus(
                    self.port, ctypes.byref(message), ctypes.byref(key), ctypes.byref(pid), 100)
                if not ok:
                    if ctypes.get_last_error() == 258:  # WAIT_TIMEOUT, bounded stop latency
                        continue
                    raise ProcessCleanupUnconfirmed()
                if message.value == 6:  # JOB_OBJECT_MSG_NEW_PROCESS
                    with self.guard:
                        if key.value != 1 or not pid.value:
                            raise ProcessCleanupUnconfirmed()
                        self.retain(pid.value)
                        self.guard.notify_all()
        except BaseException:  # health: allow BLE001 -- a receiver failure must cancel the real job and permanently refuse acknowledgment
            with self.guard:
                self.failed = True
                api.TerminateJobObject(self.job._handle, 1)
                self.guard.notify_all()

    def stop(self) -> None:
        # Receiver never acquires job._lock; joining under that lock cannot invert
        # job/receiver locks. Do not hold guard across join.
        self.stopped.set()
        if self.thread is not None:
            if self.thread.is_alive():
                # Wake the blocked receiver; its finite API timeout remains a fallback
                # if posting fails, rather than stranding shutdown in a join.
                if not self.job._api.PostQueuedCompletionStatus(self.port, 0, 1, None):
                    self.failed = True
            self.thread.join()
        if self.port is not None:
            if not self.job._api.CloseHandle(self.port):
                raise ProcessCleanupUnconfirmed()
            self.port = None


class _WindowsJob:
    def __init__(self):
        self._lock = threading.Lock()
        self._drained = False
        self._cleanup_started = False
        self._lifetime: _LifetimeMembers | None = None
        self._api = ctypes.WinDLL("kernel32", use_last_error=True)
        for name, args, result in (
            ("CreateJobObjectW", [ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE),
            ("SetInformationJobObject", [wintypes.HANDLE, ctypes.c_int,
                                         ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
            ("AssignProcessToJobObject", [wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL),
            ("CloseHandle", [wintypes.HANDLE], wintypes.BOOL),
            ("TerminateJobObject", [wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
            ("QueryInformationJobObject", [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.c_void_p], wintypes.BOOL),
            ("OpenProcess", [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
            ("IsProcessInJob", [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)],
             wintypes.BOOL),
            ("WaitForSingleObject", [wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD),
            ("CreateIoCompletionPort", [wintypes.HANDLE, wintypes.HANDLE, ctypes.c_size_t,
                                        wintypes.DWORD], wintypes.HANDLE),
            ("GetQueuedCompletionStatus", [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                            ctypes.POINTER(ctypes.c_size_t),
                                            ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD], wintypes.BOOL),
            ("PostQueuedCompletionStatus", [wintypes.HANDLE, wintypes.DWORD,
                                             ctypes.c_size_t, ctypes.c_void_p], wintypes.BOOL),
        ):
            fn = getattr(self._api, name)
            fn.argtypes = args
            fn.restype = result
        # NULL security attributes create a non-inheritable, unnamed owner handle.
        self._handle = self._api.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            limits = _ExtendedLimits()
            # Neither BREAKAWAY_OK nor SILENT_BREAKAWAY_OK: descendants stay contained.
            limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
            if not self._api.SetInformationJobObject(
                    self._handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                raise ctypes.WinError(ctypes.get_last_error())
        except BaseException:
            self.close()
            raise

    def assign(self, proc: subprocess.Popen) -> None:
        # Popen retains the original process handle, avoiding a PID-reuse race.
        # Serialize our own admission against the final cleanup accounting read.
        with self._lock:
            if self._cleanup_started or self._handle is None:
                raise ProcessCleanupUnconfirmed()
            if self._lifetime is None:
                if not self._api.AssignProcessToJobObject(self._handle, int(proc._handle)):
                    raise ctypes.WinError(ctypes.get_last_error())
            else:
                with self._lifetime.guard:
                    if self._lifetime.failed:
                        raise ProcessCleanupUnconfirmed()
                    if not self._api.AssignProcessToJobObject(self._handle, int(proc._handle)):
                        raise ctypes.WinError(ctypes.get_last_error())
                    # Suspended root capture cannot race an exit or PID reuse. The
                    # receiver deduplicates its NEW_PROCESS against this same handle.
                    self._lifetime.retain(proc.pid)

    def track_completion(self) -> None:
        """Opt in before first assignment; generic long-lived routers do not track."""
        with self._lock:
            if self._accounting().TotalProcesses or self._cleanup_started or self._lifetime is not None:
                raise ProcessCleanupUnconfirmed()
            self._lifetime = _LifetimeMembers(self)

    def close(self) -> None:
        """Terminate the contained tree; repeated closes are harmless."""
        with self._lock:
            if self._handle is not None:
                try:
                    if self._lifetime is not None:
                        try:
                            self._lifetime.stop()
                        finally:
                            self._release_members(self._lifetime.handles)
                finally:
                    if not self._api.CloseHandle(self._handle):
                        raise ctypes.WinError(ctypes.get_last_error())
                    self._handle = None

    def _accounting(self) -> _Accounting:
        accounting = _Accounting()
        if not self._api.QueryInformationJobObject(
                self._handle, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None):
            raise ProcessCleanupUnconfirmed()
        return accounting

    def _process_ids(self, deadline: float) -> tuple[int, ...]:
        # JobObjectBasicProcessIdList includes child jobs, unlike a parent-PID walk.
        # ERROR_MORE_DATA means the snapshot was incomplete; never use its prefix.
        capacity = 64
        while time.monotonic() < deadline and capacity <= 65536:
            buffer = ctypes.create_string_buffer(
                _ProcessIds.ProcessIdList.offset + capacity * ctypes.sizeof(ctypes.c_size_t))
            ok = self._api.QueryInformationJobObject(
                self._handle, 3, buffer, ctypes.sizeof(buffer), None)
            info = _ProcessIds.from_buffer(buffer)
            if ok and info.NumberOfProcessIdsInList == info.NumberOfAssignedProcesses:
                count = info.NumberOfProcessIdsInList
                if count > capacity:
                    raise ProcessCleanupUnconfirmed()
                return tuple((ctypes.c_size_t * count).from_buffer(
                    buffer, _ProcessIds.ProcessIdList.offset))
            if not ok and ctypes.get_last_error() != 234:  # ERROR_MORE_DATA
                raise ProcessCleanupUnconfirmed()
            capacity = max(capacity * 2, info.NumberOfAssignedProcesses)
        raise ProcessCleanupUnconfirmed()

    def _retain_member(self, pid: int, handles: dict[int, int]) -> None:
        if pid in handles:
            return
        handle = self._api.OpenProcess(0x100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
        if not handle:
            raise ProcessCleanupUnconfirmed()
        # Keep the handle even on verification failure so the caller's finally
        # releases it. Membership tests the opened object, not a reusable PID.
        handles[pid] = handle
        member = wintypes.BOOL()
        if not self._api.IsProcessInJob(handle, self._handle, ctypes.byref(member)) or not member.value:
            raise ProcessCleanupUnconfirmed()

    def _capture_members(self, handles: dict[int, int], deadline: float) -> int:
        pause = threading.Event()
        while time.monotonic() < deadline:
            for pid in self._process_ids(deadline):
                if time.monotonic() >= deadline:
                    raise ProcessCleanupUnconfirmed()
                self._retain_member(pid, handles)
            after = self._accounting()
            # ALL lifetime associations, including processes already inactive before
            # this snapshot, need native completion proof. Accounting zero is not it.
            expected = after.TotalProcesses
            if len(handles) == expected:
                return after.TotalProcesses
            if len(handles) > expected:
                raise ProcessCleanupUnconfirmed()
            pause.wait(min(0.025, max(0, deadline - time.monotonic())))
        raise ProcessCleanupUnconfirmed()

    def _wait_members(self, handles: dict[int, int], deadline: float) -> None:
        for handle in handles.values():
            remaining = max(0, deadline - time.monotonic())
            milliseconds = min(int(remaining * 1000), 0xFFFFFFFE)
            if self._api.WaitForSingleObject(handle, milliseconds) != 0:  # WAIT_OBJECT_0
                raise ProcessCleanupUnconfirmed()

    def _capture_lifetime(self, handles: dict[int, int], deadline: float) -> int:
        tracker = self._lifetime
        assert tracker is not None
        with tracker.guard:
            while time.monotonic() < deadline:
                if tracker.failed:
                    raise ProcessCleanupUnconfirmed()
                # Recover a missed notification only while the exact member can
                # still be opened and membership-verified. A vanished PID is not proof.
                for pid in self._process_ids(deadline):
                    tracker.retain(pid)
                total = self._accounting().TotalProcesses
                if len(tracker.handles) == total:
                    handles.update(tracker.handles)
                    return total
                if len(tracker.handles) > total:
                    raise ProcessCleanupUnconfirmed()
                tracker.guard.wait(min(0.025, max(0, deadline - time.monotonic())))
        raise ProcessCleanupUnconfirmed()

    def _release_members(self, handles: dict[int, int]) -> None:
        confirmed = True
        for handle in handles.values():
            if not self._api.CloseHandle(handle):
                confirmed = False
        handles.clear()
        if not confirmed:
            raise ProcessCleanupUnconfirmed()

    def terminate_and_wait(self, timeout: float = 10) -> None:
        """Await native member completion, not merely termination bookkeeping.

        TerminateJobObject may remove members from accounting and the PID list
        before their process handles signal. Pin verified members beforehand and
        use a shared deadline for capture and native waits. A concurrent birth
        not covered by those handles is an explicit unsafe cleanup, never an ack.
        """
        with self._lock:
            if self._drained:
                return
            if self._handle is None or self._cleanup_started:
                # An incomplete first attempt may have removed unobserved members
                # from enumeration. A second empty snapshot cannot repair that proof.
                raise ProcessCleanupUnconfirmed()
            self._cleanup_started = True
            deadline = time.monotonic() + timeout
            handles: dict[int, int] = {}
            try:
                try:
                    if self._lifetime is None:
                        total = self._capture_members(handles, deadline)
                    else:
                        total = self._capture_lifetime(handles, deadline)
                finally:
                    # Capture failure must still request whole-tree termination.
                    if not self._api.TerminateJobObject(self._handle, 1):
                        raise ProcessCleanupUnconfirmed()
                self._wait_members(handles, deadline)
                if self._lifetime is not None:
                    self._lifetime.stop()
                after = self._accounting()
                if (after.ActiveProcesses or after.TotalProcesses != total
                        or (self._lifetime is not None and self._lifetime.failed)):
                    raise ProcessCleanupUnconfirmed()
            finally:
                if self._lifetime is None:
                    self._release_members(handles)
                else:
                    try:
                        self._lifetime.stop()
                    finally:
                        self._release_members(self._lifetime.handles)
            self._drained = True


_CREDENTIAL_ENV_MARKERS = ("_API_KEY", "_TOKEN", "_SECRET", "PASSWORD", "_CREDENTIALS")


def server_child_env(base_env: Mapping[str, str]) -> dict[str, str]:
    """Return the environment a native inference child (llama-server) gets.

    Provider and tool credentials never belong in a native child that talks to nobody but
    us — and on Windows they are not merely leaked: the bundled OpenMP runtime died with
    STATUS_HEAP_CORRUPTION during initialisation with one `*_API_KEY` present and loaded fine
    with only that variable removed (#116109, confirmed on a model-free libomp.dll probe).
    Everything else (PATH, CUDA_*, HSA_*, OMP_*, TEMP, …) passes through untouched. Applied by
    the llama-server supervisor only: spawn_server is also the generic bounded-probe spawner
    (git / PowerShell / update probes), whose children legitimately need GH_TOKEN, HF_TOKEN, …
    """
    return {
        key: value for key, value in base_env.items()
        if not any(marker in key.upper() for marker in _CREDENTIAL_ENV_MARKERS)
    }


def spawn_server(cmd, *, owned: bool = False, completion_barrier: bool = False,
                 **kwargs) -> tuple[subprocess.Popen, _WindowsJob | None]:
    """Start a router, returning its process and an owner-held containment handle.

    Keep the job until shutdown and call close() to terminate the entire tree.
    Windows closes it automatically if the owner dies. On POSIX ``owned=True`` gives
    the same guarantee: the router leads its own process group (its model children
    stay in it) and that group goes to this process's owner-death supervisor, which
    kills it the moment the owner dies by any cause (#126631). Without it Popen's
    ordinary behavior applies (this is also the generic bounded-probe spawner, whose
    short-lived children need no supervision). Assignment happens before the
    child's first instruction.

    ``completion_barrier`` opts short Windows secure commands into lifetime native
    handle tracking (at most 4096 members). Ordinary long-lived router ownership is
    unchanged: no receiver thread or retained member history without this option.
    """
    if sys.platform != "win32":
        if not owned:
            return subprocess.Popen(cmd, **kwargs), None
        from hermes_cli.process_identity import spawn_owned

        return spawn_owned(cmd, purpose="llama-server", **kwargs), None
    job = _WindowsJob()
    proc = None
    try:
        if completion_barrier:
            job.track_completion()
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | 0x00000004  # CREATE_SUSPENDED
        proc = subprocess.Popen(cmd, **kwargs)
        job.assign(proc)
        psutil.Process(proc.pid).resume()
        return proc, job
    except BaseException:
        confirmed = True
        try:
            if proc is not None:
                # Assignment may have failed: closing an empty job is not enough.
                proc.kill()
                proc.wait(timeout=10)
                job.terminate_and_wait(timeout=10)
        except BaseException:  # health: allow BLE001 -- preserve a fixed cleanup-failure classification even for interruption during failed spawn cleanup
            confirmed = False
        finally:
            try:
                job.close()
            except BaseException:  # health: allow BLE001 -- setup cleanup must return an explicit unsafe classification if handle release fails
                confirmed = False
            finally:
                if proc is not None:
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        if stream is not None:
                            stream.close()
                    proc._handle.Close()
        if not confirmed:
            raise ProcessCleanupUnconfirmed() from None
        raise
