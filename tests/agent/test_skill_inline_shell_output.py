"""Inline-shell snippets never turn a silent failure into an empty (looks-fine) result."""
import os
import shlex

from agent.delegation_context import (
    DELEGATED_CHILD_ENV_MARKER,
    KANBAN_ENV_KEYS,
    delegated_child_context,
)
from agent.skill_preprocessing import run_inline_shell


def test_silent_nonzero_exit_returns_marker(tmp_path):
    """rc!=0 with no stdout and no stderr is the interpreter-never-ran signature (#116818)."""
    out = run_inline_shell("exit 3", tmp_path, 5)
    assert out.strip() and "3" in out


def test_nonzero_exit_with_stderr_keeps_the_diagnostic(tmp_path):
    assert run_inline_shell('printf "diag" >&2; exit 3', tmp_path, 5) == "diag"


def test_inline_shell_propagates_delegated_child_environment(tmp_path, monkeypatch):
    owner_home = str(tmp_path / 'owning-home')
    board = str(tmp_path / 'board')
    monkeypatch.setenv('HERMES_HOME', owner_home)
    monkeypatch.setenv(DELEGATED_CHILD_ENV_MARKER, board)
    monkeypatch.setenv('HERMES_SESSION_SOURCE', 'kanban')
    for key in KANBAN_ENV_KEYS:
        monkeypatch.setenv(key, 'worker-fixture')
    checks = [
        f'[[ "$HERMES_HOME" == {shlex.quote(owner_home)} ]]',
        f'[[ "${DELEGATED_CHILD_ENV_MARKER}" == {shlex.quote(board)} ]]',
        '[[ -z "${HERMES_SESSION_SOURCE+x}" ]]',
        *(f'[[ -z "${{{key}+x}}" ]]' for key in KANBAN_ENV_KEYS),
    ]
    with delegated_child_context():
        result = run_inline_shell(' && '.join([*checks, 'printf child-scope-ok']), tmp_path, 5)

    assert result == 'child-scope-ok'
    assert os.environ['HERMES_KANBAN_TASK'] == 'worker-fixture'
    assert os.environ['HERMES_SESSION_SOURCE'] == 'kanban'
