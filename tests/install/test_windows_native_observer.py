"""Protocol contracts are synthetic; Windows-marked cases exercise the real OS."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).parent / "e2e-assets/windows-native-observer.py"


def test_cli_failure_is_fixed_json_without_private_input(tmp_path):
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(SCRIPT), str(tmp_path)],
                            input='private-invalid-json', capture_output=True, text=True, check=False, timeout=30)
    assert result.stdout.strip() in {
        '{"ok":false,"error":"query"}', '{"ok":false,"error":"platform"}',
    }
    assert result.stderr == ""
    assert result.returncode == 1


def load_observer():
    spec = importlib.util.spec_from_file_location("windows_native_observer", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("query", [
    {}, {"op": "private-command"}, {"op": "detail", "pid": True},
    {"op": "listeners", "port": 65536}, {"op": "topology", "extra": "secret"},
    {"op": "detail", "pid": -1},
])
def test_protocol_rejects_untyped_or_unknown_operations(query):
    observer = load_observer()
    assert observer.respond(json.dumps(query), None) == {"ok": False, "error": "query"}


def test_protocol_bounds_and_nonfinite_values():
    observer = load_observer()
    for raw in ['x' * 4097, '{"op":"detail","pid":NaN}', '{"op":"topology","op":"detail"}']:
        assert observer.respond(raw, None) == {"ok": False, "error": "query"}


def test_topology_does_not_collect_commands_and_detail_verifies_incarnation():
    from types import SimpleNamespace
    observer = load_observer()

    class Process:
        pid = 7
        def ppid(self): return 3
        def create_time(self): return 1700000000.25
        def exe(self): return str(SCRIPT.resolve())
        def is_running(self): return True
        def cmdline(self): raise AssertionError("command collection forbidden")
        def environ(self): raise AssertionError("environment collection forbidden")

    backend = SimpleNamespace(process_iter=lambda: iter([Process()]), Process=lambda pid: Process())
    assert observer.respond('{"op":"topology"}', backend) == {
        "ok": True, "result": [{"pid": 7, "parentPid": 3}]}
    detail = observer.respond('{"op":"detail","pid":7}', backend)
    assert detail == {"ok": True, "result": {"pid": 7, "parentPid": 3,
        "executable": str(SCRIPT.resolve()), "createTime": 1700000000.25}}
    Process.is_running = lambda self: False
    assert observer.respond('{"op":"detail","pid":7}', backend) == {"ok": False, "error": "unavailable"}


def test_topology_skips_idle_pid_and_unrelated_inaccessible_or_exited_processes():
    from types import SimpleNamespace
    observer = load_observer()
    class Gone(Exception): pass
    class Denied(Exception): pass
    def denied(): raise Denied("private")
    def gone(): raise Gone("private")
    processes = [SimpleNamespace(pid=0, ppid=lambda: 0), SimpleNamespace(pid=4, ppid=denied),
                 SimpleNamespace(pid=5, ppid=gone), SimpleNamespace(pid=7, ppid=lambda: 3)]
    backend = SimpleNamespace(process_iter=lambda: iter(processes), NoSuchProcess=Gone, AccessDenied=Denied)
    assert observer.respond('{"op":"topology"}', backend) == {
        "ok": True, "result": [{"pid": 7, "parentPid": 3}]}


def test_tcp_filter_keeps_both_families_competitors_and_rejects_unknown_owner():
    from types import SimpleNamespace
    import socket
    observer = load_observer()
    def row(pid, family=socket.AF_INET, status="LISTEN", port=1234):
        return SimpleNamespace(pid=pid, family=family, status=status,
            laddr=SimpleNamespace(ip="::1" if family == socket.AF_INET6 else "127.0.0.1", port=port))
    rows = [row(7), row(7, socket.AF_INET6), row(8), row(9, status="ESTABLISHED"), row(10, port=1235)]
    backend = SimpleNamespace(CONN_LISTEN="LISTEN", net_connections=lambda kind: rows)
    result = observer.respond('{"op":"listeners","port":1234}', backend)
    assert result["ok"] is True
    assert {item["pid"] for item in result["result"]} == {7, 8}
    assert len(result["result"]) == 3
    rows.append(row(None))
    assert observer.respond('{"op":"listeners","port":1234}', backend) == {"ok": False, "error": "unavailable"}


def test_exceptions_and_oversize_metadata_never_escape():
    from types import SimpleNamespace
    observer = load_observer()
    def broken(): raise RuntimeError("private-token-path")
    assert observer.respond('{"op":"topology"}', SimpleNamespace(process_iter=broken)) == {
        "ok": False, "error": "unavailable"}
    rows = [SimpleNamespace(pid=1, ppid=lambda: 0)] * 16385
    assert observer.respond('{"op":"topology"}', SimpleNamespace(process_iter=lambda: iter(rows))) == {
        "ok": False, "error": "bounds"}


def test_dependency_origin_rejects_symlink_escape_and_unpaired_extension(tmp_path):
    observer = load_observer()
    site = tmp_path / "site"
    site.mkdir()
    package = site / "psutil"
    package.mkdir()
    module = package / "__init__.py"
    extension = package / "native.pyd"
    module.touch(); extension.touch()
    observer.validate_origins(site, module, extension)
    outside = tmp_path / "private-extension.pyd"
    outside.touch()
    with pytest.raises(ValueError, match="origin"):
        observer.validate_origins(site, module, outside)
    extension.unlink(); extension.symlink_to(outside)
    with pytest.raises(ValueError, match="origin"):
        observer.validate_origins(site, module, extension)


def test_origin_rejects_python_extension_impostor_before_executing_dependency_code(tmp_path):
    site = tmp_path / "site"
    package = site / "psutil"
    package.mkdir(parents=True)
    sentinel = tmp_path / "must-not-execute"
    (package / "__init__.py").write_text(f"from pathlib import Path; Path({str(sentinel)!r}).touch()")
    (package / "_psutil_windows.py").write_text("pass")
    code = ("import runpy,sys; module=runpy.run_path(sys.argv[1]); "
            "module['load_backend'](sys.argv[2])")
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(SCRIPT), str(site)],
                            capture_output=True, check=False, timeout=30)
    assert result.returncode != 0
    assert not sentinel.exists()


@pytest.mark.platforms("windows")
@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_native_windows_listener_process_identity_and_closed_socket(tmp_path, address):
    """Real OS evidence: no psutil mocks, app report, fake PID, or fake ledger."""
    import ctypes
    from ctypes import wintypes
    import os
    import shutil
    import socket
    import psutil

    # sys.executable can name a venv redirector, not this process's loaded image.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    image = ctypes.create_unicode_buffer(32768)
    image_size = wintypes.DWORD(len(image))
    # Flags=0 requests a Win32 path; size is in characters, excluding NUL on success.
    if not kernel32.QueryFullProcessImageNameW(
        kernel32.GetCurrentProcess(), 0, image, ctypes.byref(image_size),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    assert 0 < image_size.value < len(image)

    # Use the host constants rather than relying on POSIX's IPv6 numeric value.
    family = socket.AF_INET if address == "127.0.0.1" else socket.AF_INET6
    site = tmp_path / "site"
    site.mkdir()
    shutil.copytree(Path(psutil.__file__).resolve().parent, site / "psutil")
    sentinel = tmp_path / "must-not-execute"
    (site / "hostile.pth").write_text(f"import pathlib; pathlib.Path({str(sentinel)!r}).touch()\n")
    (site / "sitecustomize.py").write_text(f"import pathlib; pathlib.Path({str(sentinel)!r}).touch()\n")

    def observe(query):
        result = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(SCRIPT), str(site)],
            input=json.dumps(query), capture_output=True, text=True, check=False, timeout=30)
        assert result.stderr == ""
        assert "Traceback" not in result.stdout
        return json.loads(result.stdout)

    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, 0))
        listener.listen()
        port = listener.getsockname()[1]
        owners = observe({"op": "listeners", "port": port})
        assert owners["ok"] is True
        assert {row["pid"] for row in owners["result"]} == {os.getpid()}
        own = observe({"op": "detail", "pid": os.getpid()})["result"]
        assert own["parentPid"] == os.getppid()
        assert Path(own["executable"]).samefile(image.value)
        assert abs(own["createTime"] - psutil.Process().create_time()) < 0.001
        assert not {"command", "argv", "environment", "cwd"} & own.keys()
        topology = observe({"op": "topology"})["result"]
        assert {"pid": os.getpid(), "parentPid": os.getppid()} in topology
    assert observe({"op": "listeners", "port": port}) == {"ok": True, "result": []}
    child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", "pass"])
    child.wait(timeout=30)
    assert observe({"op": "detail", "pid": child.pid}) == {"ok": False, "error": "unavailable"}
    assert not sentinel.exists()
