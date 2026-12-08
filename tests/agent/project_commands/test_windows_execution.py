"""Native Windows secret execution: real Git Bash, jobs, pipes and process identities."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
import shlex

import sys
import threading

import psutil
import pytest

pytestmark = pytest.mark.platforms("windows")

_TREE = '''import json, subprocess, sys, threading
from pathlib import Path
import psutil
root, role = Path(sys.argv[1]), sys.argv[2]
p = psutil.Process()
(root / (role + '.json')).write_text(json.dumps({'pid': p.pid, 'created': p.create_time()}))
if role == 'parent':
    subprocess.Popen([sys.executable, __file__, str(root), 'grandchild'])
    while not (root / 'grandchild.json').exists(): threading.Event().wait(.025)
    (root / 'ready').write_text('ready')
threading.Event().wait(60)
'''


def _alive(identity):
    try:
        process = psutil.Process(identity['pid'])
        return process.create_time() == identity['created'] and process.is_running()
    except psutil.NoSuchProcess:
        return False


def tree_command(workspace, *, background=False):
    script = workspace / 'native tree.py'
    script.write_text(_TREE)
    command = ' '.join(shlex.quote(str(p).replace('\\', '/'))
                       for p in (sys.executable, script, workspace)) + ' parent'
    if background:
        command += ' & while [ ! -f ready ]; do sleep .025; done'
    return command


def identities(workspace):
    return [json.loads((workspace / f'{role}.json').read_text()) for role in ('parent', 'grandchild')]


def assert_dead(workspace):
    assert all(not _alive(identity) for identity in identities(workspace))


@pytest.fixture(autouse=True)
def cleanup_disposable_tree(tmp_path):
    yield
    owned = []
    for name in ('parent', 'grandchild'):
        receipt = tmp_path / f'{name}.json'
        if receipt.exists():
            identity = json.loads(receipt.read_text())
            if _alive(identity):
                process = psutil.Process(identity['pid'])
                owned.extend([process, *process.children(recursive=True)])
    for process in reversed(owned):
        try:
            process.kill()
            process.wait(timeout=5)
        except psutil.NoSuchProcess:
            pass


@pytest.mark.parametrize('stop', ['timeout', 'cancel', 'background'])
def test_windows_stops_parent_and_grandchild_before_return(tmp_path, stop):
    from agent.vault_backends.project_commands.execution import execute

    command = tree_command(tmp_path, background=stop == 'background')
    result = execute(command, tmp_path, {'TOKEN': 'fixture-password'}, 6 if stop == 'timeout' else 20,
                     admission=nullcontext,
                     cancelled=lambda: stop == 'cancel' and (tmp_path / 'ready').exists())
    assert result['timed_out'] == (stop == 'timeout')
    assert result['cancelled'] == (stop == 'cancel')
    assert result['_cleanup_confirmed'] is True
    assert_dead(tmp_path)


@pytest.mark.parametrize('secret', ['fixture-private-password', '/fäke/credential +?'])
def test_windows_clean_environment_private_acl_and_no_framework_value_argv(tmp_path, monkeypatch, caplog, secret):
    import win32api
    import win32security
    from agent.vault_backends.project_commands.execution import execute
    from hermes_cli.local_runtime import processes


    monkeypatch.setenv('PARENT_CREDENTIAL', 'must-not-inherit')
    monkeypatch.setenv('BASH_ENV', str(tmp_path / 'startup'))
    (tmp_path / 'startup').write_text('echo startup-ran')
    spawn = processes.spawn_server
    seen = {}

    def checked(command, **kwargs):
        env = kwargs['env']
        seen.update(env)
        assert all(name == name.upper() for name in env)
        assert 'PARENT_CREDENTIAL' not in env and 'BASH_ENV' not in env and 'BW_SESSION' not in env
        assert secret not in repr(command)
        assert all(env[name] == env['HOME'] for name in ('TMPDIR', 'TMP', 'TEMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA'))
        descriptor = win32security.GetFileSecurity(env['HOME'], win32security.DACL_SECURITY_INFORMATION)
        assert descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
        dacl = descriptor.GetSecurityDescriptorDacl()
        assert dacl is not None
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        try:
            own_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        finally:
            token.Close()
        allowed = {win32security.ConvertSidToStringSid(own_sid), 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4'}
        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)
            if ace[0][0] == win32security.ACCESS_ALLOWED_ACE_TYPE:
                assert win32security.ConvertSidToStringSid(ace[2]) in allowed
        return spawn(command, **kwargs)

    monkeypatch.setattr(processes, 'spawn_server', checked)
    command = 'printf "%s" "$TOKEN"; ' + shlex.quote(sys.executable.replace('\\', '/')) + ' -c ' + shlex.quote(
        "import os,socket; s=socket.socket(); s.close(); print(os.environ['TOKEN'],end=''); print('socket-ok')")
    result = execute(command, tmp_path, {'TOKEN': secret}, 20, admission=nullcontext, cancelled=lambda: False)
    assert result['exit_code'] == 0 and not result['output_withheld']
    assert result['stdout'].replace('\r\n', '\n') == '[REDACTED][REDACTED]socket-ok\n'
    assert 'startup-ran' not in result['stdout']
    assert not Path(seen['HOME']).exists()
    assert 'TOKEN' not in os.environ
    assert secret not in repr(result) + caplog.text


@pytest.mark.parametrize('stream', [1, 2])
def test_windows_overflow_withholds_both_streams_without_spill(tmp_path, stream):
    from agent.vault_backends.project_commands.execution import execute

    script = f'import os; os.write({3-stream},b"fixture-prefix"); os.write({stream},b"x"*1048577)'
    command = shlex.quote(sys.executable.replace('\\', '/')) + ' -c ' + shlex.quote(script)
    before = set(tmp_path.iterdir())
    result = execute(command, tmp_path, {'TOKEN': 'fixture-prefix-secret'}, 20,
                     admission=nullcontext, cancelled=lambda: False)
    assert result['output_withheld'] and result['stdout'] == result['stderr'] == ''
    assert result['_cleanup_confirmed'] is True
    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize('failure', ['assign', 'resume', 'poll', 'drain'])
def test_windows_failures_are_fixed_and_never_acknowledge_unknown_cleanup(tmp_path, monkeypatch, caplog, failure):
    from agent.vault_backends.project_commands.execution import execute
    from hermes_cli.local_runtime import processes

    raw = 'fixture-exception-password'
    marker = tmp_path / 'executed'
    original_drain = processes._WindowsJob.terminate_and_wait

    def failed(*args, **kwargs):
        raise RuntimeError(raw)

    def failed_drain(job, **kwargs):
        original_drain(job, **kwargs)
        failed()

    if failure == 'assign':
        monkeypatch.setattr(processes._WindowsJob, 'assign', failed)
    elif failure == 'resume':
        monkeypatch.setattr(psutil.Process, 'resume', failed)
    elif failure == 'drain':
        monkeypatch.setattr(processes._WindowsJob, 'terminate_and_wait', failed_drain)
    polls = 0

    def cancelled():
        nonlocal polls
        polls += 1
        if failure == 'poll' and polls > 1:
            failed()
        return False

    result = execute('echo ran > executed; sleep 30', tmp_path, {'TOKEN': raw}, .5,
                     admission=nullcontext, cancelled=cancelled)
    assert result['output_withheld'] and result['stdout'] == result['stderr'] == ''
    assert raw not in repr(result) + caplog.text
    if failure in {'assign', 'resume'}:
        assert not marker.exists()
    if failure == 'drain':
        assert result['_cleanup_confirmed'] is False


@pytest.mark.parametrize('command', [
    'printf completed',
    'for i in 1 2 3; do /usr/bin/true; done; printf completed',
])
def test_windows_normally_completed_commands_keep_success_authority(tmp_path, command):
    from agent.vault_backends.project_commands.execution import execute

    result = execute(command, tmp_path, {'TOKEN': 'fixture-password'}, 20,
                     admission=nullcontext, cancelled=lambda: False)
    assert result['exit_code'] == 0
    assert result['_cleanup_confirmed'] is True
    assert result['output_withheld'] is False
    assert result['stdout'] == 'completed' and result['stderr'] == ''
