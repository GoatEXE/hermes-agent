"""Bounded concurrent pipe capture uses real children on every host."""


import subprocess
import sys
import threading

import pytest


def test_concurrent_capture_preserves_both_streams_and_always_stops():
    from agent.vault_backends.project_commands.capture import collect

    process = subprocess.Popen([sys.executable, "-c", "import os; os.write(1,b'out'); os.write(2,b'err')"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stopped = threading.Event()

    def stop():
        process.wait(timeout=5)
        stopped.set()

    result = {}
    try:
        streams = collect(process, 5, lambda: False, result, stop=stop)
        assert streams == [b"out", b"err"]
        assert stopped.is_set()
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


@pytest.mark.parametrize("stream", [1, 2])
def test_capture_overflow_stops_child_and_withholds_both_streams(stream):
    from agent.vault_backends.project_commands.capture import collect

    script = f"import os,time; os.write({3-stream},b'prefix'); os.write({stream},b'x'*1048577); time.sleep(60)"
    process = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stopped = threading.Event()

    def stop():
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        stopped.set()

    try:
        with pytest.raises(ValueError, match="^Secure command output unavailable\\.$"):
            collect(process, 5, lambda: False, {}, stop=stop)
        assert stopped.is_set() and process.poll() is not None
    finally:
        stop()
        process.stdout.close()
        process.stderr.close()
