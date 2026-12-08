"""One creator/pump thread owns a no-breakaway Job and every debug lifetime.

The caller holds the authority guard through creation and resume acknowledgment.
The owner receives only an allow bit, never the authority callback/registry guard.
"""

import ctypes as C
from pathlib import Path
import subprocess
import threading
import time

import psutil

from agent.vault_backends.project_commands.execution.windows.abi import DebugEvent, P, configure
from agent.vault_backends.project_commands.execution.windows.events import Events
from agent.vault_backends.project_commands.execution.windows.evidence import Evidence, confirmed
from hermes_cli.local_runtime.processes import _WindowsJob
from pm.shell import msys_bash_launch


class Supervisor:
    def __init__(self, shell: str, command: str, workdir: Path, env: dict[str, str]):
        self.argv = [shell, "--noprofile", "--norc", "-c", command]
        self.command_line, self.env = msys_bash_launch(self.argv, env)
        self.workdir = workdir
        self.process = None
        self.job = None
        self.k = None
        self.primary_tid = None
        self.ready, self.authorize, self.resumed, self.done, self.stop = (threading.Event() for _ in range(5))
        self.allow = False
        self.failed = False
        self.assigned = False
        self.cleanup_confirmed = False
        self.cleanup_deadline = None
        self.events = Events(self)
        self.evidence = Evidence()

    def close_handle(self, handle):
        if handle and not self.k.CloseHandle(handle):
            self.failed = True

    def prepare(self):
        if C.sizeof(P) != 8 or C.sizeof(DebugEvent) != 176:
            raise OSError("Secure command ABI unsupported.")
        self.job = _WindowsJob()  # KILL_ON_JOB_CLOSE, no breakaway flags or IOCP tracker
        self.k = configure(self.job._api)
        self.events.native_architecture(self.k.GetCurrentProcess())
        if self.k.IsDebuggerPresent():
            raise OSError("Secure command nested debugger unsupported.")
        buffer = C.create_unicode_buffer(32768)
        size = self.k.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < size < len(buffer):
            raise OSError("Secure command system image unavailable.")
        self.ntdll_path = str(Path(buffer.value) / "ntdll.dll").casefold()

    def create_root(self):
        # CPython owns original PI hProcess and closes PI hThread. PIPE/DEVNULL
        # remain ordinary Popen stdio, with CPython's explicit inheritance list.
        self.process = subprocess.Popen(
            self.command_line, executable=self.argv[0], cwd=self.workdir, env=self.env, close_fds=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=0x1 | 0x4 | 0x08000000)  # DEBUG_PROCESS | CREATE_SUSPENDED | NO_WINDOW
        self.job.assign(self.process)
        self.assigned = True
        self.verify_suspended()

    def verify_suspended(self):
        # The pinned, still-suspended root has exactly its initial thread. Check
        # ownership before touching the opened thread; never infer suspension from
        # process status. No child code has run and the root cannot recycle its ID.
        threads = psutil.Process(self.process.pid).threads()
        if len(threads) != 1:
            raise OSError("Secure command initial thread unavailable.")
        self.primary_tid = threads[0].id
        thread = self.k.OpenThread(0x0802, False, self.primary_tid)  # QUERY_LIMITED | SUSPEND_RESUME
        if not thread:
            raise OSError("Secure command initial thread unavailable.")
        try:
            if self.k.GetProcessIdOfThread(thread) != self.process.pid:
                raise OSError("Secure command initial thread unavailable.")
            if self.k.SuspendThread(thread) != 1 or self.k.ResumeThread(thread) != 2:
                raise OSError("Secure command initial suspension unavailable.")
        finally:
            self.close_handle(thread)
        if self.failed:
            raise OSError("Secure command initial thread unavailable.")

    def resume_root(self):
        # Existing Windows resume primitive; CREATE event will still fence user
        # code until the same creator thread captures and continues it later.
        psutil.Process(self.process.pid).resume()

    def stop_tree(self):
        if self.cleanup_deadline is not None:
            return
        self.cleanup_deadline = time.monotonic() + 10
        if self.job is not None and not self.k.TerminateJobObject(self.job._handle, 1):
            self.failed = True
        if self.process is not None and not self.assigned:
            if not self.k.TerminateProcess(int(self.process._handle), 1):
                if self.k.WaitForSingleObject(int(self.process._handle), 0) != 0:
                    self.failed = True

    def sample(self):
        self.events.sample_members()
        root_reaped = False
        if self.process is not None:
            root_reaped = self.process.poll() is not None
        accounting = self.job._accounting()
        members = self.events.members.values()
        self.evidence = Evidence(
            total=accounting.TotalProcesses, retained=sum(bool(m.handle) for m in members),
            continued=sum(m.exit_continued for m in members if m.handle),
            signaled=sum(m.signaled for m in members), active=accounting.ActiveProcesses,
            outstanding=self.events.outstanding, root_reaped=root_reaped, errors=self.failed)
        return self.evidence

    def loop(self):
        while True:
            if self.failed or self.stop.is_set():
                self.stop_tree()
            if self.cleanup_deadline is not None and time.monotonic() >= self.cleanup_deadline:
                self.failed = True
                break
            event = DebugEvent()
            if self.k.WaitForDebugEvent(C.byref(event), 25):
                self.events.dispatch(event)
                if self.events.outstanding:
                    break  # A failed continuation cannot be repaired by another wait.
            elif C.get_last_error() not in (121, 258):
                self.failed = True
            e = self.sample()
            if (e.active == 0 and e.root_reaped and e.continued == e.retained == e.signaled
                    and all(m.exit_continued for m in self.events.members.values())):
                break  # Termination condition only: lifetime gaps still refuse below.
        e = self.sample()
        if self.process.returncode != self.events.root_exit or not confirmed(e):
            self.failed = True
        self.cleanup_confirmed = not self.failed

    def drain_failure(self):
        self.failed = True
        if self.k is None:
            return
        try:
            self.stop_tree()
            if self.process is not None:
                self.loop()
        except BaseException:  # health: allow BLE001 -- best-effort native draining can only leave cleanup unconfirmed
            self.cleanup_confirmed = False

    def release(self):
        for member in self.events.members.values():
            self.close_handle(member.handle)
        if self.job is not None:
            try:
                self.job.close()
            except BaseException:  # health: allow BLE001 -- a failed native release permanently refuses acknowledgment
                self.failed = True
        self.cleanup_confirmed = self.cleanup_confirmed and not self.failed

    def run(self):
        try:
            self.prepare()
            self.create_root()
            self.ready.set()
            if not self.authorize.wait(5) or not self.allow or self.stop.is_set() or self.failed:
                self.stop_tree()
            else:
                self.resume_root()
            self.resumed.set()
            self.loop()
        except BaseException:  # health: allow BLE001 -- never emit secret-bearing creation/event/exception payloads from the owner thread
            self.drain_failure()
        finally:
            try:
                self.release()
            except BaseException:  # health: allow BLE001 -- never let finalizer failures emit owner-thread payloads or retain a success bit
                self.failed = True
                self.cleanup_confirmed = False
            finally:
                self.ready.set()
                self.resumed.set()
                self.done.set()

    def start(self):
        # health: allow HX012 -- profile-neutral owner consumes only explicit per-run argv/env/handles; no ambient profile/config/authority reads
        thread = threading.Thread(target=self.run, name="secure-command-debug-owner", daemon=True)
        thread.start()
