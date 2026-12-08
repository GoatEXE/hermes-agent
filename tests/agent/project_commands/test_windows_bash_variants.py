"""Native transport contracts for the two standard Git for Windows Bash images.

Only variants beside a canonically resolved Git installation are exercised;
missing images skip explicitly. Non-Windows collection is not native evidence.
"""

import os
from pathlib import Path

import pytest

from tests.agent.project_commands.test_windows_execution import (
    test_windows_preserves_exception_helper_code_argument as _argument_contract,
)

pytestmark = pytest.mark.platforms('windows')


@pytest.fixture(params=['git-bin', 'git-usr-bin'])
def bash_variant(request, tmp_path, monkeypatch):
    from agent.vault_backends.project_commands.environment import child_environment
    from agent.vault_backends.project_commands.execution import orchestrator

    # Discovery itself must use a clean pre-delivery environment, not ambient startup hooks.
    parent = dict(os.environ)
    resolve = orchestrator.managed_shell.bash
    resolved = resolve(probe_env=child_environment('win32', str(tmp_path)))
    discovery_parent_unchanged = dict(os.environ) == parent
    assert discovery_parent_unchanged, 'Canonical discovery changed the parent environment'
    if not resolved:
        pytest.skip('Canonical Git Bash unavailable')
    image = Path(resolved).resolve()
    suffix = tuple(part.lower() for part in image.parts[-3:])
    if suffix == ('usr', 'bin', 'bash.exe'):
        root = image.parents[2]
    elif tuple(part.lower() for part in image.parts[-2:]) == ('bin', 'bash.exe'):
        root = image.parents[1]
    else:
        pytest.skip('Canonical Bash is not a standard Git for Windows image')
    if not ((root / 'usr/bin/msys-2.0.dll').is_file() and (root / 'cmd/git.exe').is_file()):
        pytest.skip('Canonical installation lacks the standard Git for Windows layout')
    relative = {'git-bin': 'bin/bash.exe', 'git-usr-bin': 'usr/bin/bash.exe'}[request.param]
    candidate = root / relative
    if not candidate.is_file():
        pytest.skip(request.param + ' unavailable')

    private_homes = []

    def selected(*, probe_env=None):
        assert probe_env is not None, 'Missing private discovery environment'
        private = probe_env.get('HOME', '')
        clean = bool(private) and probe_env == child_environment('win32', private)
        assert clean, 'Discovery environment is not clean and pre-delivery'
        assert Path(private).is_dir(), 'Private discovery directory unavailable'
        private_homes.append(private)
        return str(candidate)

    monkeypatch.setattr(orchestrator.managed_shell, 'bash', selected)
    try:
        yield
    finally:
        assert len(private_homes) == 1, 'Expected one private shell selection'
        removed = all(not Path(home).exists() for home in private_homes)
        assert removed, 'Private execution directory survived cleanup'


@pytest.mark.parametrize('control', ['bash_builtin', 'native_argv'])
def test_windows_standard_git_bash_preserves_helper_argument(tmp_path, bash_variant, control):
    # Reuse the exact original inert Windows-repr payload and both equality oracles.
    # Its real supervised executor must still prove cleanup, exit and capture success.
    parent = dict(os.environ)
    try:
        _argument_contract(tmp_path, control)
    finally:
        execution_parent_unchanged = dict(os.environ) == parent
        assert execution_parent_unchanged, 'Native variant execution changed the parent environment'
