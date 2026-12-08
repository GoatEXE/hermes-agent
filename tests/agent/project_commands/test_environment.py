"""Runtime environment transforms take the target family as data, never fake the host."""

import pytest


def test_windows_environment_normalizes_names_and_replaces_native_profile_locations():
    from agent.vault_backends.project_commands.environment import clean_environment

    base = {'Path': 'runtime-bin', 'SystemRoot': 'C:/Windows', 'windir': 'C:/Windows',
            'ComSpec': 'C:/Windows/System32/cmd.exe', 'PATHEXT': '.EXE;.CMD',
            'APPDATA': 'real-profile', 'USERPROFILE': 'real-profile', 'TEMP': 'real-temp',
            'PARENT_PASSWORD': 'must-not-inherit', 'BW_SESSION': 'must-not-inherit',
            'MSYS2_ENV_CONV_EXCL': 'parent-value', 'BASH_ENV': 'startup'}
    original = dict(base)
    env = clean_environment(base, 'win32', 'C:/private/run')
    assert base == original
    assert env['PATH'] == 'runtime-bin' and env['SYSTEMROOT'] == 'C:/Windows'
    assert env['WINDIR'] == 'C:/Windows' and env['COMSPEC'] == 'C:/Windows/System32/cmd.exe'
    assert env['MSYS_NO_PATHCONV'] == '1' and env['MSYS2_ARG_CONV_EXCL'] == '*'
    assert env['MSYS2_ENV_CONV_EXCL'] == '*'
    assert env['PYTHONUTF8'] == '1' and env['PYTHONIOENCODING'] == 'utf-8'
    assert all(env[key] == 'C:/private/run' for key in ('HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TMPDIR', 'TMP', 'TEMP'))
    assert all(name == name.upper() for name in env)
    assert not {'PARENT_PASSWORD', 'BW_SESSION', 'BASH_ENV'} & env.keys()


def test_windows_environment_refuses_missing_os_runtime():
    from agent.vault_backends.project_commands.environment import clean_environment

    with pytest.raises(ValueError, match='^Secure command environment unavailable\\.$'):
        clean_environment({'PATH': 'runtime-bin'}, 'win32', 'C:/private/run')
