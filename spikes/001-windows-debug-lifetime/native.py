"""Disposable Windows x64 ABI and pump. No production completion oracle is used."""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import threading
import time
from types import SimpleNamespace

from contract import Evidence, StartupPolicy, confirmed, exception_status, first_startup_exception

D = C.c_uint32
P = C.c_void_p
B = C.c_int32
W = C.c_uint16


class ExceptionRecord(C.Structure):
    _fields_ = [("code", D), ("flags", D), ("record", P), ("address", P),
                ("count", D), ("information", C.c_size_t * 15)]


class ExceptionInfo(C.Structure):
    _fields_ = [("record", ExceptionRecord), ("first", D)]


class CreateInfo(C.Structure):
    _fields_ = [("file", P), ("process", P), ("thread", P), ("base", P),
                ("offset", D), ("size", D), ("tls", P), ("start", P),
                ("name", P), ("unicode", W)]


class LoadInfo(C.Structure):
    _fields_ = [("file", P), ("base", P), ("offset", D), ("size", D),
                ("name", P), ("unicode", W)]


class EventData(C.Union):
    _fields_ = [("exception", ExceptionInfo), ("create", CreateInfo),
                ("load", LoadInfo), ("exit_code", D)]


class DebugEvent(C.Structure):
    _fields_ = [("kind", D), ("pid", D), ("tid", D), ("data", EventData)]


def api():
    k = C.WinDLL("kernel32", use_last_error=True)
    definitions = (
        ("WaitForDebugEvent", [C.POINTER(DebugEvent), D], B),
        ("ContinueDebugEvent", [D, D, D], B),
        ("DuplicateHandle", [P, P, P, C.POINTER(P), D, B, D], B),
        ("GetCurrentProcess", [], P),
        ("GetHandleInformation", [P, C.POINTER(D)], B),
        ("CloseHandle", [P], B),
        ("SuspendThread", [P], D), ("ResumeThread", [P], D),
        ("WaitForSingleObject", [P, D], D),
        ("GetExitCodeProcess", [P, C.POINTER(D)], B),
        ("TerminateProcess", [P, D], B),
        ("GetSystemDirectoryW", [C.c_wchar_p, D], D),
        ("GetFinalPathNameByHandleW", [P, C.c_wchar_p, D, D], D),
        ("GetModuleHandleW", [C.c_wchar_p], P),
        ("GetProcAddress", [P, C.c_char_p], P),
    )
    for name, args, result in definitions:
        function = getattr(k, name)
        function.argtypes, function.restype = args, result
    return k


@dataclass
class Member:
    handle: int
    tid: int
    startup: bool = False
    startup_refused: bool = False
    ntdll_base: int = 0
    exit_continued: bool = False
    signaled: bool = False


class Pump:
    def __init__(self, case, work, command, environment,
                 startup_policy: StartupPolicy = "exact-export"):
        self.case, self.work, self.command, self.environment = case, work, command, environment
        self.startup_policy: StartupPolicy = startup_policy
        self.ready, self.authorize, self.done = (threading.Event() for _ in range(3))
        self.members = {}
        self.errors = set()
        self.events = [0] * 10
        self.outstanding = False
        self.root = self.primary = self.root_pid = None
        self.root_exit = None
        self.root_event_exit = None
        self.root_reaped = False
        self.assigned = False
        self.suspend_verified = self.resumed = self.killed = False
        self.suppressed = self.historical = self.late_gate = self.pending_cancel = False
        self.forward_first = self.forward_second = 0
        self.first_unknown_startup = None
        self.evidence = Evidence()
        self.job = None
        self.deadline = time.monotonic() + 20
        self.cleanup_deadline = None

    def fail(self, category):
        self.errors.add(category)

    def close(self, handle):
        if handle and not self.k.CloseHandle(handle):
            self.fail("close")

    def stop_tree(self):
        if self.killed:
            return
        self.killed = True
        self.cleanup_deadline = time.monotonic() + 10
        if self.job is not None:
            if not self.job._api.TerminateJobObject(self.job._handle, 1):
                self.fail("terminate")
        # The root might exist but assignment might have failed.
        if self.root and not self.assigned and not self.k.TerminateProcess(self.root, 1):
            if self.k.WaitForSingleObject(self.root, 0) != 0:
                self.fail("terminate")

    def system_image(self):
        buffer = C.create_unicode_buffer(32768)
        size = self.k.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < size < len(buffer):
            raise RuntimeError
        self.ntdll_path = str(Path(buffer.value) / "ntdll.dll").casefold()
        module = self.k.GetModuleHandleW("ntdll.dll")
        site = self.k.GetProcAddress(module, b"DbgBreakPoint") if module else None
        if not module or not site:
            raise RuntimeError
        # Exact local export RVA, rebased only after identifying the debuggee's
        # system ntdll file. No process memory, broad image-range whitelist or
        # unknown-address fallback for the default exact-export policy.
        self.startup_rva = site - module

    def load(self, event):
        info = event.data.load
        try:
            if info.file:
                buffer = C.create_unicode_buffer(32768)
                size = self.k.GetFinalPathNameByHandleW(info.file, buffer, len(buffer), 0)
                if not 0 < size < len(buffer):
                    self.fail("image_identity")
                elif buffer.value.removeprefix("\\\\?\\").casefold() == self.ntdll_path:
                    member = self.members.get(event.pid)
                    if member is not None:
                        member.ntdll_base = info.base
        finally:
            self.close(info.file)

    def capture(self, event):
        info = event.data.create
        try:
            if event.pid in self.members or len(self.members) >= 128:
                self.fail("history")
                return
            member = Member(0, event.tid)
            self.members[event.pid] = member
            if self.case == "suppressed" and event.pid != self.root_pid and not self.suppressed:
                self.suppressed = True
                return
            duplicate = P()
            own = self.k.GetCurrentProcess()
            if not self.k.DuplicateHandle(own, info.process, own, C.byref(duplicate),
                                          0x101000, False, 0):
                self.fail("capture")
                return
            member.handle = duplicate.value
            flags = D()
            belongs = B()
            if (not self.k.GetHandleInformation(member.handle, C.byref(flags))
                    or flags.value & 1):
                self.fail("inheritance")
            if (not self.job._api.IsProcessInJob(member.handle, self.job._handle,
                                                 C.byref(belongs)) or not belongs.value):
                self.fail("membership")
            if (self.case == "outstanding" and self.late_gate
                    and event.pid != self.root_pid):
                self.pending_cancel = True
                # Kill while this CREATE event is outstanding; continue it below.
                self.stop_tree()
        finally:
            # Windows owns event hProcess/hThread through EXIT continuation.
            self.close(info.file)

    def exception(self, event):
        info = event.data.exception
        member = self.members.get(event.pid)
        if member is None:
            return 0x80010001
        address = info.record.address or 0
        exact_site = (member.ntdll_base != 0
                      and address == member.ntdll_base + self.startup_rva)
        status = exception_status(info.record.code, bool(info.first), event.tid == member.tid,
                                  not member.startup and not member.startup_refused,
                                  exact_site, self.startup_policy,
                                  member.ntdll_base != 0)
        if status == 0x10002:
            member.startup = True
        else:
            if member.startup and info.record.code in (0xE0424242, 0x80000003):
                if info.first:
                    self.forward_first += 1
                else:
                    self.forward_second += 1
            elif not member.startup:
                if self.startup_policy == "fixture-creation":
                    # A failed creation-phase gate permanently closes this member's window.
                    member.startup_refused = True
                # Unknown startup sites are forwarded, never swallowed.
                self.first_unknown_startup = first_startup_exception(
                    self.first_unknown_startup, info.record.code, bool(info.first),
                    event.tid == member.tid, member.ntdll_base != 0, exact_site, member.startup,
                    member.ntdll_base != 0
                    and address == member.ntdll_base + self.startup_rva + 1)
                self.fail("startup_exception")
        return status

    def dispatch(self, event):
        self.outstanding = True
        status = 0x80010001 if event.kind == 1 else 0x10002
        if 1 <= event.kind <= 9:
            self.events[event.kind] += 1
        else:
            self.fail("event_kind")
        try:
            if event.kind == 3:
                self.capture(event)
            elif event.kind == 6:
                self.load(event)
            elif event.kind == 1:
                status = self.exception(event)
            elif event.kind == 9:
                self.fail("rip")
            elif event.kind == 5 and event.pid == self.root_pid:
                self.root_event_exit = event.data.exit_code
        except BaseException:  # health: allow BLE001 -- latch failure and continue the outstanding event before stopping the tree
            self.fail("event_processing")
        finally:
            if self.errors:
                self.stop_tree()
            if not self.k.ContinueDebugEvent(event.pid, event.tid, status):
                self.fail("continue")
            else:
                self.outstanding = False
                if event.kind == 5 and event.pid in self.members:
                    self.members[event.pid].exit_continued = True

    def sample(self):
        # Zero-time waits only, AFTER EXIT continuation. Never block the pump.
        for member in self.members.values():
            if member.handle and member.exit_continued and not member.signaled:
                wait = self.k.WaitForSingleObject(member.handle, 0)
                if wait == 0:
                    member.signaled = True
                elif wait != 258:
                    self.fail("wait")
        if self.root and not self.root_reaped:
            wait = self.k.WaitForSingleObject(self.root, 0)
            if wait == 0:
                code = D()
                if self.k.GetExitCodeProcess(self.root, C.byref(code)):
                    self.root_exit, self.root_reaped = code.value, True
                else:
                    self.fail("root_exit")
            elif wait != 258:
                self.fail("root_wait")
        accounting = self.job._accounting()
        self.evidence = Evidence(
            total=accounting.TotalProcesses, retained=sum(bool(m.handle) for m in self.members.values()),
            continued=sum(m.exit_continued for m in self.members.values() if m.handle),
            signaled=sum(m.signaled for m in self.members.values()),
            active=accounting.ActiveProcesses, outstanding=self.outstanding,
            root_reaped=self.root_reaped, errors=bool(self.errors))
        return accounting

    def gates(self, accounting):
        if self.case in ("late", "outstanding") and not self.late_gate:
            if (self.work / "child-ready").exists():
                self.late_gate = True
                (self.work / "birth").touch()
        if self.case == "late" and (self.work / "grandchild-ready").exists():
            self.stop_tree()
        if self.case in ("short", "suppressed") and (self.work / "short-done").exists():
            if accounting.TotalProcesses > accounting.ActiveProcesses:
                self.historical = True
                self.stop_tree()

    def loop(self):
        while True:
            if time.monotonic() >= (self.cleanup_deadline or self.deadline):
                self.fail("deadline")
                if self.killed:
                    break
                self.stop_tree()
            event = DebugEvent()
            if self.k.WaitForDebugEvent(C.byref(event), 25):
                self.dispatch(event)
                if self.outstanding:
                    # A failed continuation cannot be fixed by another wait.
                    break
            elif C.get_last_error() not in (121, 258):
                self.fail("pump")
            accounting = self.sample()
            self.gates(accounting)
            if self.errors:
                self.stop_tree()
            if (self.evidence.total > 0 and self.evidence.active == 0
                    and self.evidence.continued == self.evidence.retained
                    and self.evidence.signaled == self.evidence.retained
                    and all(m.exit_continued for m in self.members.values())
                    and self.root_reaped):
                # This is a termination condition, not a success condition: gaps
                # still refuse below. Active=0 freezes births in a no-breakaway job.
                break
        self.sample()
        if self.root_reaped and self.root_event_exit != self.root_exit:
            self.fail("root_exit_mismatch")
        if not confirmed(self.evidence):
            self.fail("proof")

    def create_root(self):
        import _winapi
        import msvcrt

        # A null HANDLE is not the NUL device: tools such as cat reject invalid
        # stdout even when no bytes are written. Inherit only this owned device.
        with open(os.devnull, "r+b", buffering=0) as device:
            handle = msvcrt.get_osfhandle(device.fileno())
            os.set_handle_inheritable(handle, True)
            startup = subprocess.STARTUPINFO(lpAttributeList={"handle_list": [handle]})
            startup.dwFlags = subprocess.STARTF_USESTDHANDLES
            startup.hStdInput = startup.hStdOutput = startup.hStdError = handle
            return _winapi.CreateProcess(
                self.command[0], subprocess.list2cmdline(self.command), None, None, True,
                0x1 | 0x4 | 0x400 | 0x08000000, self.environment, str(self.work), startup)

    def run(self):
        # Thread creating the debuggee is the ONLY event-pump/continue owner.
        try:
            from hermes_cli.local_runtime.processes import _WindowsJob

            self.k = api()
            if C.sizeof(P) != 8 or C.sizeof(DebugEvent) != 176:
                self.fail("abi")
                return
            self.system_image()
            self.job = _WindowsJob()  # keep KILL_ON_JOB_CLOSE; no IOCP tracker
            self.root, self.primary, self.root_pid, _ = self.create_root()
            self.job.assign(SimpleNamespace(_handle=self.root, pid=self.root_pid))
            self.assigned = True
            previous = self.k.SuspendThread(self.primary)
            if previous != 1:
                self.fail("suspend")
            elif self.k.ResumeThread(self.primary) != 2:
                self.fail("suspend_restore")
            else:
                self.suspend_verified = True
            self.ready.set()
            if not self.authorize.wait(min(3, max(0, self.deadline - time.monotonic()))):
                self.fail("authorization_timeout")
            if self.case == "deny" or self.errors:
                self.stop_tree()
            elif self.k.ResumeThread(self.primary) != 1:
                self.fail("resume")
                self.stop_tree()
            else:
                self.resumed = True
            # Resume does not require waiting for a debug event that itself might
            # require resume. CREATE still prevents userspace until continuation.
            self.loop()
        except BaseException:  # health: allow BLE001 -- creator faults must terminate/drain owned children without exposing native payloads
            self.fail("owner")
            if hasattr(self, "k"):
                self.stop_tree()
                if self.root and self.job is not None:
                    try:
                        self.loop()
                    except BaseException:  # health: allow BLE001 -- failed best-effort draining remains an explicit refusal
                        self.fail("cleanup")
        finally:
            for member in self.members.values():
                self.close(member.handle)
            if self.root:
                self.close(self.root)
            if self.primary:
                self.close(self.primary)
            if self.job is not None:
                try:
                    self.job.close()
                except BaseException:  # health: allow BLE001 -- close failures invalidate the experiment without raw exception output
                    self.fail("job_close")
            self.ready.set()
            self.done.set()
