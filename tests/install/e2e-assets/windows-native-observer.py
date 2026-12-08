"""Private, bundled-smoke Windows observation; never reads argv or environments.

The harness supplies a compatible interpreter and dependency site. The observer
runs with -I -S -B, never enters application launchers, and never executes .pth.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import importlib
import importlib.machinery
import ipaddress
import json
import math
from pathlib import Path
import socket
import sys


class Operation(str, Enum):
    TOPOLOGY = "topology"
    DETAIL = "detail"
    LISTENERS = "listeners"


@dataclass(frozen=True)
class Query:
    op: Operation
    value: int = 0


class ObservationError(Exception):
    """Only fixed protocol categories cross the subprocess boundary."""


def integer(value, minimum=1, maximum=2**32 - 1):
    return type(value) is int and minimum <= value <= maximum


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("query")
    return result


def parse_query(raw):
    if len(raw.encode("utf-8")) > 4096:
        raise ValueError("query")
    query = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(query, dict):
        raise ValueError("query")
    fields = {"topology": {"op"}, "detail": {"op", "pid"}, "listeners": {"op", "port"}}
    op = query.get("op")
    if not isinstance(op, str) or op not in fields or set(query) != fields[op]:
        raise ValueError("query")
    if op == "detail" and not integer(query["pid"]):
        raise ValueError("query")
    if op == "listeners" and not integer(query["port"], maximum=65535):
        raise ValueError("query")
    return Query(Operation(op), query.get("pid", query.get("port", 0)))


def topology(backend, query: Query):
    rows = []
    for process in backend.process_iter():
        if process.pid == 0:
            continue  # Windows' idle pseudo-process cannot own the observed listener.
        if len(rows) >= 16384:
            raise ObservationError("bounds")
        try:
            parent = process.ppid()
        except (backend.NoSuchProcess, backend.AccessDenied):
            continue
        if not integer(process.pid) or not integer(parent, minimum=0):
            raise ObservationError("unavailable")
        rows.append({"pid": process.pid, "parentPid": parent})
    return rows


def detail(backend, query: Query):
    process = backend.Process(query.value)
    started = process.create_time()
    executable = process.exe()
    parent = process.ppid()
    # Fresh identity on both sides of the selected metadata read; cached PID
    # enumeration and a surviving PID alone do not establish an incarnation.
    if not process.is_running() or backend.Process(process.pid).create_time() != started:
        raise ObservationError("unavailable")
    if (not isinstance(started, (int, float)) or isinstance(started, bool)
            or not math.isfinite(started) or started <= 0 or not integer(parent, minimum=0)):
        raise ObservationError("unavailable")
    if not isinstance(executable, str) or not executable or not Path(executable).is_absolute():
        raise ObservationError("unavailable")
    if len(executable) > 32768:
        raise ObservationError("bounds")
    return {"pid": process.pid, "parentPid": parent, "executable": executable, "createTime": started}


def listeners(backend, query: Query):
    rows = set()
    for connection in backend.net_connections(kind="tcp"):
        if connection.status != backend.CONN_LISTEN or not connection.laddr or connection.laddr.port != query.value:
            continue
        if not integer(connection.pid) or connection.family not in (socket.AF_INET, socket.AF_INET6):
            raise ObservationError("unavailable")
        address = connection.laddr.ip
        if len(address) > 128:
            raise ObservationError("bounds")
        ipaddress.ip_address(address.split("%", 1)[0])
        family = 4 if connection.family == socket.AF_INET else 6
        rows.add((connection.pid, address, family))
        if len(rows) > 16384:
            raise ObservationError("bounds")
    return [{"pid": pid, "address": address, "family": family} for pid, address, family in sorted(rows)]


def respond(raw, backend):
    try:
        query = parse_query(raw)
    except (ValueError, TypeError, UnicodeError):
        return {"ok": False, "error": "query"}
    operations = {"topology": topology, "detail": detail, "listeners": listeners}
    try:
        result = {"ok": True, "result": operations[query.op](backend, query)}
        if len(json.dumps(result).encode("utf-8")) > 1048576:
            raise ObservationError("bounds")
        return result
    except ObservationError as error:
        return {"ok": False, "error": error.args[0]}
    except Exception:
        # Includes OS access denial and process/socket exit races. Never print
        # psutil exceptions: they can contain private executable paths.
        return {"ok": False, "error": "unavailable"}


def validate_origins(site, module, extension):
    site = Path(site).resolve(strict=True)
    package = site / "psutil"
    for member in (module, extension):
        path = Path(member).resolve(strict=True)
        if not path.is_file() or not path.is_relative_to(package):
            raise ValueError("origin")


def load_backend(site):
    site = Path(site)
    if not site.is_absolute() or not site.is_dir():
        raise ValueError("origin")
    site = site.resolve(strict=True)
    # Reject escaping package/extension origins before any dependency code runs.
    package = importlib.machinery.PathFinder.find_spec("psutil", [str(site)])
    extension_spec = importlib.machinery.PathFinder.find_spec("psutil._psutil_windows", [str(site / "psutil")])
    if (package is None or extension_spec is None
            or not isinstance(extension_spec.loader, importlib.machinery.ExtensionFileLoader)):
        raise ValueError("origin")
    validate_origins(site, package.origin, extension_spec.origin)
    # Append, never addsitedir: stdlib precedence remains and no .pth runs.
    sys.path.append(str(site))
    backend = importlib.import_module("psutil")
    extension = importlib.import_module("psutil._psutil_windows")
    validate_origins(site, backend.__file__, extension.__file__)
    if not any(str(extension.__file__).endswith(suffix) for suffix in importlib.machinery.EXTENSION_SUFFIXES):
        raise ValueError("origin")
    return backend


def main() -> int:
    result = {"ok": False, "error": "platform"}
    if sys.platform == "win32":
        try:
            if len(sys.argv) != 2:
                raise ValueError("origin")
            raw = sys.stdin.buffer.read(4097).decode("utf-8")
            try:
                parse_query(raw)
            except (ValueError, TypeError, UnicodeError):
                result = {"ok": False, "error": "query"}
            else:
                backend = load_backend(sys.argv[1])
                result = respond(raw, backend)
        except Exception:
            result = {"ok": False, "error": "origin"}
    sys.stdout.write(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
