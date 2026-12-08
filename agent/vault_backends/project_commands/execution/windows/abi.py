"""Win64 debug ABI. Load kernel32 only within the run owner."""

import ctypes as C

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


def configure(k):
    definitions = (
        ("WaitForDebugEvent", [C.POINTER(DebugEvent), D], B),
        ("ContinueDebugEvent", [D, D, D], B),
        ("DuplicateHandle", [P, P, P, C.POINTER(P), D, B, D], B),
        ("GetCurrentProcess", [], P), ("IsDebuggerPresent", [], B),
        ("IsWow64Process2", [P, C.POINTER(W), C.POINTER(W)], B),
        ("GetHandleInformation", [P, C.POINTER(D)], B),
        ("CloseHandle", [P], B), ("OpenThread", [D, B, D], P),
        ("GetProcessIdOfThread", [P], D),
        ("SuspendThread", [P], D), ("ResumeThread", [P], D),
        ("WaitForSingleObject", [P, D], D), ("GetExitCodeProcess", [P, C.POINTER(D)], B),
        ("TerminateProcess", [P, D], B), ("GetSystemDirectoryW", [C.c_wchar_p, D], D),
        ("GetFinalPathNameByHandleW", [P, C.c_wchar_p, D, D], D),
    )
    for name, args, result in definitions:
        function = getattr(k, name)
        function.argtypes, function.restype = args, result
    return k
