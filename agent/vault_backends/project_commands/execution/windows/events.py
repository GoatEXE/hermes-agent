"""Owner-thread event handling: retain before Continue, never reopen event PIDs."""

import ctypes as C

from agent.vault_backends.project_commands.execution.windows.abi import B, D, P, W
from agent.vault_backends.project_commands.execution.windows.evidence import Member, exception_status


class Events:
    def __init__(self, owner):
        self.owner = owner
        self.members: dict[int, Member] = {}
        self.outstanding = False
        self.root_exit = None
        self.counts = [0] * 10

    def native_architecture(self, handle):
        process, native = W(), W()
        k = self.owner.k
        if not k.IsWow64Process2(handle, C.byref(process), C.byref(native)):
            raise OSError("Secure command architecture unavailable.")
        if process.value or native.value != 0x8664:
            raise OSError("Secure command architecture unsupported.")

    def capture(self, event):
        owner, info = self.owner, event.data.create
        try:
            if event.pid in self.members or len(self.members) >= 4096:
                raise OSError("Secure command lifetime unavailable.")
            member = Member(0, event.tid)
            self.members[event.pid] = member
            duplicate = P()
            own = owner.k.GetCurrentProcess()
            if not owner.k.DuplicateHandle(own, info.process, own, C.byref(duplicate),
                                          0x101000, False, 0):
                raise OSError("Secure command handle unavailable.")
            member.handle = duplicate.value
            flags, belongs = D(), B()
            if (not owner.k.GetHandleInformation(member.handle, C.byref(flags)) or flags.value & 1
                    or not owner.k.IsProcessInJob(member.handle, owner.job._handle, C.byref(belongs))
                    or not belongs.value):
                raise OSError("Secure command membership unavailable.")
            self.native_architecture(member.handle)
            if event.pid == owner.process.pid and event.tid != owner.primary_tid:
                raise OSError("Secure command primary thread unavailable.")
        finally:
            # hProcess/hThread are DEBUG subsystem-owned, unlike this hFile and
            # our noninheritable duplicate retained through native completion.
            owner.close_handle(info.file)

    def load(self, event):
        owner, info = self.owner, event.data.load
        try:
            if not info.file:
                # A null file never identifies ntdll. The creation-phase gate
                # below refuses unless a real ntdll image handle was verified;
                # unrelated later DLLs need no image-identity fallback.
                return
            buffer = C.create_unicode_buffer(32768)
            size = owner.k.GetFinalPathNameByHandleW(info.file, buffer, len(buffer), 0)
            if not 0 < size < len(buffer):
                raise OSError("Secure command image identity unavailable.")
            if buffer.value.removeprefix("\\\\?\\").casefold() == owner.ntdll_path:
                self.members[event.pid].ntdll_base = info.base
        finally:
            owner.close_handle(info.file)

    def exception(self, event):
        member = self.members.get(event.pid)
        if member is None:
            self.owner.failed = True
            return 0x80010001
        info = event.data.exception
        status = exception_status(member, info.record.code, bool(info.first), event.tid)
        if member.startup_refused:
            self.owner.failed = True
        return status

    def dispatch(self, event):
        owner = self.owner
        self.outstanding = True
        status = 0x80010001 if event.kind == 1 else 0x10002
        try:
            if not 1 <= event.kind <= 9:
                raise OSError("Secure command event unavailable.")
            self.counts[event.kind] += 1
            handlers = {1: self.exception, 3: self.capture, 6: self.load}
            handler = handlers.get(event.kind)
            if handler is not None:
                outcome = handler(event)
                if event.kind == 1:
                    status = outcome
            if event.kind == 9:
                owner.failed = True
            if event.kind == 5 and event.pid == owner.process.pid:
                self.root_exit = event.data.exit_code
        except BaseException:  # health: allow BLE001 -- continue outstanding native events before cleanup; no raw exception output
            owner.failed = True
        finally:
            try:
                if owner.failed:
                    owner.stop_tree()
            finally:
                if not owner.k.ContinueDebugEvent(event.pid, event.tid, status):
                    owner.failed = True
                else:
                    self.outstanding = False
                    if event.kind == 5 and event.pid in self.members:
                        self.members[event.pid].exit_continued = True

    def sample_members(self):
        for member in self.members.values():
            if member.handle and member.exit_continued and not member.signaled:
                wait = self.owner.k.WaitForSingleObject(member.handle, 0)
                if wait == 0:
                    member.signaled = True
                elif wait != 258:
                    self.owner.failed = True
