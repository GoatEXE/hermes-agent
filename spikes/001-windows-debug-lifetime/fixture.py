"""Synthetic file-gated processes. No credential or output capture path."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
import sys
import time


def wait_for(path):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise SystemExit(90)


def spawn(work, role):
    return subprocess.Popen([sys.executable, __file__, "--work", str(work), "--role", role],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--role", required=True, choices=(
        "root", "short", "short-child", "late", "late-child", "grandchild",
        "exception", "breakpoint"))
    args = parser.parse_args()
    work, role = args.work, args.role
    (work / ("ran" if role not in ("short-child", "late-child", "grandchild") else role)).touch()
    if role == "root":
        return 23
    if role == "short-child":
        return 7
    if role == "short":
        child = spawn(work, "short-child")
        if child.wait(timeout=15) != 7:
            return 91
        (work / "short-done").touch()
        wait_for(work / "never")
    if role == "late":
        child = spawn(work, "late-child")
        return child.wait(timeout=20)
    if role == "late-child":
        (work / "child-ready").touch()
        wait_for(work / "birth")
        child = spawn(work, "grandchild")
        return child.wait(timeout=20)
    if role == "grandchild":
        (work / "grandchild-ready").touch()
        wait_for(work / "never")
    if role in ("exception", "breakpoint"):
        kernel = C.WinDLL("kernel32", use_last_error=True)
        kernel.SetErrorMode.argtypes, kernel.SetErrorMode.restype = [C.c_uint32], C.c_uint32
        kernel.SetErrorMode(0x0002 | 0x8000)
        if role == "breakpoint":
            kernel.DebugBreak.argtypes, kernel.DebugBreak.restype = [], None
            kernel.DebugBreak()
        else:
            kernel.RaiseException.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32, C.c_void_p]
            kernel.RaiseException.restype = None
            kernel.RaiseException(0xE0424242, 1, 0, None)
        return 92  # Reaching this means the debugger swallowed an app exception.
    return 93


if __name__ == "__main__":
    try:
        result = main()
    except Exception:  # health: allow BLE001 -- synthetic child failures expose only a fixed exit code
        result = 94
    raise SystemExit(result)
