"""Execute the actual generated Bash boundary; no simulated Windows lifecycle."""
import os
import subprocess
import sys

import pytest


@pytest.mark.parametrize(("child_exit", "root_exit"), [(23, 23), (7, 95)])
@pytest.mark.parametrize("metadata_available", [True, False])
def test_generated_script_preserves_wait_semantics(
    monkeypatch, tmp_path, child_exit, root_exit, metadata_available,
):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_RUNTIME_DIR", str(tmp_path / "runtime"))
    from pm.shell import bash
    from main import build_bash_script, read_bash_diagnostics

    shell = bash()
    if shell is None:
        pytest.skip("Bash is required for the semantics regression")
    program = tmp_path / "synthetic program.py"
    program.write_text(f"raise SystemExit({child_exit})\n", encoding="utf-8")
    command = [sys.executable, str(program)]
    if not metadata_available:
        for name in ("bash-other-status", "bash-pipeline-status", "bash-resolved-cat",
                     "bash-resolved-python"):
            (tmp_path / name).mkdir()
    environment = dict(os.environ)
    environment.pop("BASH_ENV", None)
    environment.pop("ENV", None)
    result = subprocess.run(
        [shell, "--noprofile", "--norc", "-c", build_bash_script(command, tmp_path)],
        env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=10, check=False,
    )
    assert result.returncode == root_exit
    expected = {
        "other_wait_status": child_exit, "pipeline_wait_status": child_exit,
        "resolved_cat": True, "resolved_python": True,
    }
    if not metadata_available:
        expected = dict.fromkeys(expected, "unavailable")
    assert read_bash_diagnostics(tmp_path) == expected


def test_invalid_stdout_reproduces_recorded_pipeline_failure(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_RUNTIME_DIR", str(tmp_path / "runtime"))
    from pm.shell import bash
    from main import build_bash_script, read_bash_diagnostics

    shell = bash()
    if shell is None:
        pytest.skip("Bash is required for the semantics regression")
    program = tmp_path / "synthetic.py"
    program.write_text("raise SystemExit(23)\n", encoding="utf-8")
    environment = {key: value for key, value in os.environ.items()
                   if key not in {"BASH_ENV", "ENV"}}
    result = subprocess.run(
        [shell, "--noprofile", "--norc", "-c",
         "exec 1>&-; " + build_bash_script([sys.executable, str(program)], tmp_path)],
        env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=10, check=False,
    )
    assert result.returncode == 95
    assert read_bash_diagnostics(tmp_path) == {
        "other_wait_status": 23, "pipeline_wait_status": 1,
        "resolved_cat": True, "resolved_python": True,
    }


def test_bounded_reader_rejects_payloads_without_output(tmp_path, capsys):
    from main import read_bash_diagnostics

    for payload in (b"private-payload", b"23\nprivate-payload", b"9" * 100_000,
                    b"-1", b"256\n", b"", b"\xff", b"23\x00"):
        (tmp_path / "bash-other-status").write_bytes(payload)
        assert read_bash_diagnostics(tmp_path) == {
            "other_wait_status": "unavailable", "pipeline_wait_status": "unavailable",
            "resolved_cat": "unavailable", "resolved_python": "unavailable",
        }
    (tmp_path / "bash-other-status").write_bytes(b"255\n")
    (tmp_path / "bash-pipeline-status").write_bytes(b"0\n")
    (tmp_path / "bash-resolved-cat").write_bytes(b"0\n")
    (tmp_path / "bash-resolved-python").write_bytes(b"2\n")
    assert read_bash_diagnostics(tmp_path) == {
        "other_wait_status": 255, "pipeline_wait_status": 0,
        "resolved_cat": False, "resolved_python": "unavailable",
    }
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
