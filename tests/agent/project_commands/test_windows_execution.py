"""Native Windows secret execution: real Git Bash, jobs, pipes and process identities."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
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
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor


    monkeypatch.setenv('PARENT_CREDENTIAL', 'must-not-inherit')
    monkeypatch.setenv('BASH_ENV', str(tmp_path / 'startup'))
    (tmp_path / 'startup').write_text('echo startup-ran')
    spawn = Supervisor.create_root
    seen = {}

    def checked(owner):
        env = owner.env
        seen.update(env)
        assert all(name == name.upper() for name in env)
        assert 'PARENT_CREDENTIAL' not in env and 'BASH_ENV' not in env and 'BW_SESSION' not in env
        assert secret not in repr(owner.argv)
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
        seen["called"] = True
        return spawn(owner)

    monkeypatch.setattr(Supervisor, 'create_root', checked)
    command = 'printf "%s" "$TOKEN"; ' + shlex.quote(sys.executable.replace('\\', '/')) + ' -c ' + shlex.quote(
        "import os,socket; s=socket.socket(); s.close(); print(os.environ['TOKEN'],end=''); print('socket-ok')")
    result = execute(command, tmp_path, {'TOKEN': secret}, 20, admission=nullcontext, cancelled=lambda: False)
    assert seen['called']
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
    from agent.vault_backends.project_commands.execution.windows.runner import WindowsRunner

    original_drain = WindowsRunner._stop
    injected = []

    def failed(*args, **kwargs):
        injected.append(True)
        raise RuntimeError(raw)

    def failed_drain(job, **kwargs):
        original_drain(job, **kwargs)
        failed()

    if failure == 'assign':
        monkeypatch.setattr(processes._WindowsJob, 'assign', failed)
    elif failure == 'resume':
        monkeypatch.setattr(psutil.Process, 'resume', failed)
    elif failure == 'drain':
        monkeypatch.setattr(WindowsRunner, '_stop', failed_drain)
    polls = 0

    def cancelled():
        nonlocal polls
        polls += 1
        if failure == 'poll' and polls > 1:
            failed()
        return False

    result = execute('echo ran > executed; sleep 30', tmp_path, {'TOKEN': raw}, .5,
                     admission=nullcontext, cancelled=cancelled)
    assert injected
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

@pytest.mark.parametrize('revoke', [False, True])
def test_windows_rechecks_authority_after_creation_before_resume(tmp_path, monkeypatch, revoke):
    from contextlib import contextmanager
    from agent.vault_backends.project_commands.execution import execute
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor

    active = False
    created = threading.Event()
    calls = []
    create, resume = Supervisor.create_root, Supervisor.resume_root

    @contextmanager
    def admission():
        nonlocal active
        active = True
        try:
            yield
        finally:
            active = False

    def create_checked(owner):
        assert active
        calls.append(('create', threading.get_ident()))
        create(owner)
        created.set()

    def resume_checked(owner):
        assert active
        calls.append(('resume', threading.get_ident()))
        return resume(owner)

    monkeypatch.setattr(Supervisor, 'create_root', create_checked)
    monkeypatch.setattr(Supervisor, 'resume_root', resume_checked)
    result = execute('echo ran > executed', tmp_path, {'TOKEN': 'fixture-secret'}, 20,
                     admission=admission, cancelled=lambda: revoke and created.is_set())
    assert created.is_set()
    assert [name for name, _ in calls] == (['create'] if revoke else ['create', 'resume'])
    assert all(tid != threading.get_ident() for _, tid in calls)
    assert len({tid for _, tid in calls}) == 1
    assert result['cancelled'] is revoke
    assert result['_cleanup_confirmed'] is True
    assert (tmp_path / 'executed').exists() is not revoke


@pytest.mark.parametrize('case', ['historical', 'late', 'outstanding', 'missing'])
def test_windows_barrier_proves_short_and_late_lifetimes_before_return(tmp_path, monkeypatch, case):
    from agent.vault_backends.project_commands.execution import execute
    from agent.vault_backends.project_commands.execution.windows.events import Events
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor
    from agent.vault_backends.project_commands.execution.windows.evidence import confirmed

    observed = []
    owner_create, capture = Supervisor.create_root, Events.capture
    triggered = threading.Event()

    def created(owner):
        owner_create(owner)
        observed.append(owner)

    def captured(events, event):
        owner = events.owner
        if event.pid != owner.process.pid and case in {'outstanding', 'missing'} and not triggered.is_set():
            triggered.set()
            if case == 'missing':
                owner.close_handle(event.data.create.file)
                return  # Deliberate missing CREATE capture; total cannot match.
            capture(events, event)
            owner.stop_tree()  # Retain first; terminate while CREATE is still outstanding.
            return
        capture(events, event)

    monkeypatch.setattr(Supervisor, 'create_root', created)
    monkeypatch.setattr(Events, 'capture', captured)
    command = 'for i in 1 2 3 4 5 6; do /usr/bin/true; done; printf completed'
    if case == 'late':
        command = tree_command(tmp_path)
    result = execute(command, tmp_path, {'TOKEN': 'fixture-secret'}, 20, admission=nullcontext,
                     cancelled=lambda: case == 'late' and (tmp_path / 'ready').exists())
    assert len(observed) == 1
    owner = observed[0]
    assert owner.done.is_set()
    assert result['_cleanup_confirmed'] is (case != 'missing')
    assert confirmed(owner.evidence) is (case != 'missing')
    if case == 'missing':
        assert triggered.is_set() and result['output_withheld']
        assert owner.evidence.total > owner.evidence.retained
        assert owner.evidence.root_reaped
    else:
        assert owner.evidence.retained > 1
        assert all(m.exit_continued and m.signaled for m in owner.events.members.values())
    if case == 'historical':
        assert result['exit_code'] == 0 and result['stdout'] == 'completed'
    if case == 'late':
        assert result['cancelled'] and owner.evidence.retained >= 3
        assert_dead(tmp_path)
    if case == 'outstanding':
        assert triggered.is_set()


def _exception_stderr_diagnostic(stderr):
    categories = {
        'SyntaxError': 'syntax_error', 'IndentationError': 'indentation_error',
        'TabError': 'tab_error', 'UnicodeDecodeError': 'unicode_decode_error',
        'UnicodeEncodeError': 'unicode_encode_error', 'OSError': 'os_error',
        'FileNotFoundError': 'file_not_found', 'PermissionError': 'permission_error',
        'ImportError': 'import_error', 'ModuleNotFoundError': 'module_not_found',
        'ValueError': 'value_error', 'TypeError': 'type_error',
        'NameError': 'name_error', 'RuntimeError': 'runtime_error',
    }
    # Only an unindented, known exception header can contribute diagnostic data.
    headers = list(re.finditer(
        r'^(?P<name>' + '|'.join(categories) + r')(?::(?P<message>[^\r\n]*))?\r?$',
        stderr, re.MULTILINE,
    ))
    final = headers[-1] if headers else None
    return {
        'stderr_exception': categories[final['name']] if final else ('other' if stderr else 'none'),
        'stderr_unicodeescape': bool(final and 'unicodeescape' in (final['message'] or '')),
    }


@pytest.mark.parametrize('helper_mode', ['original', 'instrumented'])
@pytest.mark.parametrize('kind,expected', [('handled', 94), ('breakpoint', 0x80000003)])
def test_windows_forwards_real_application_exceptions(tmp_path, monkeypatch, kind, expected, helper_mode):
    from agent.vault_backends.project_commands.execution import execute
    from agent.vault_backends.project_commands.execution.windows.events import Events

    forwarded = []
    exception = Events.exception

    def observed(events, event):
        status = exception(events, event)
        if event.data.exception.record.code == (0xE0424242 if kind == 'handled' else 0x80000003):
            if status == 0x80010001:
                forwarded.append(bool(event.data.exception.first))
        return status

    monkeypatch.setattr(Events, 'exception', observed)

    setup = ('import ctypes as C,sys\nk=C.WinDLL("kernel32")\n'
             'k.SetErrorMode.argtypes=[C.c_uint32]\nk.SetErrorMode(0x8002)\n')
    fault = 'k.DebugBreak.argtypes=[]\nk.DebugBreak()\n'
    if kind == 'handled':
        fault = ('k.RaiseException.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,C.c_void_p]\n'
                 'try:\n k.RaiseException(0xE0424242,1,0,None)\nexcept OSError:\n sys.exit(94)\n')
    child = tmp_path / 'fault.py'
    child.write_text(setup + fault + 'sys.exit(92)\n')
    # Inspect the native child's real DWORD status, not Bash's exit translation.
    script = ('import subprocess,sys,pathlib; '
              f'p=subprocess.run([sys.executable,{str(child)!r}]); '
              'pathlib.Path("fault-status").write_text(str(p.returncode)); '
              f'sys.exit(0 if p.returncode == {expected} else 97)')
    if helper_mode == 'instrumented':
        # Pre-spawn I/O can perturb the failure; this arm diagnoses, not replaces, the control.
        script = (
            'def breadcrumb(name, value):\n'
            ' try:\n'
            '  with open(name, "w", encoding="ascii") as stream: stream.write(value)\n'
            ' except OSError:\n'
            '  return\n'  # Diagnostic writes must not replace the original helper outcome.
            'try:\n'
            ' breadcrumb("fault-helper-stage", "entered")\n'
            ' import subprocess,sys,pathlib\n'
            ' breadcrumb("fault-helper-stage", "imports_done")\n'
            ' breadcrumb("fault-helper-stage", "spawn_enter")\n'
            f' p=subprocess.run([sys.executable,{str(child)!r}])\n'
            ' breadcrumb("fault-helper-stage", "spawn_returned")\n'
            ' pathlib.Path("fault-status").write_text(str(p.returncode))\n'
            ' breadcrumb("fault-helper-stage", "status_written")\n'
            f' sys.exit(0 if p.returncode == {expected} else 97)\n'
            'except Exception as error:\n'
            ' category = {OSError: "os_error", FileNotFoundError: "file_not_found",\n'
            '  PermissionError: "permission_error", ImportError: "import_error",\n'
            '  ModuleNotFoundError: "module_not_found", ValueError: "value_error",\n'
            '  TypeError: "type_error"}.get(type(error), "other")\n'
            ' breadcrumb("fault-helper-error", category)\n'
            ' raise\n')
    command = shlex.quote(sys.executable.replace('\\', '/')) + ' -c ' + shlex.quote(script)
    result = execute(command, tmp_path, {'TOKEN': 'fixture-secret'}, 20,
                     admission=nullcontext, cancelled=lambda: False)

    def diagnostic_value(name, allowed):
        try:
            with (tmp_path / name).open(encoding='ascii') as stream:
                value = stream.read(64)
        except FileNotFoundError:
            return 'missing'
        except (OSError, UnicodeError):
            return 'unreadable'
        return value if value in allowed else 'other'

    print(json.dumps({
        'schema': 'windows_exception_fixture_v1', 'kind': kind, 'helper_mode': helper_mode,
        'result': {name: result[name] for name in (
            'exit_code', 'timed_out', 'cancelled', 'output_withheld', '_cleanup_confirmed')},
        **_exception_stderr_diagnostic(result['stderr']),
        'receipt_exists': (tmp_path / 'fault-status').exists(),
        'receipt_status': diagnostic_value('fault-status', {'0', '1', '92', '94', '97', '100', '101', '2147483651'}),
        'forward_first': forwarded.count(True), 'forward_second': forwarded.count(False),
        'helper_stage': diagnostic_value('fault-helper-stage', {
            'entered', 'imports_done', 'spawn_enter', 'spawn_returned', 'status_written'}),
        'helper_error': diagnostic_value('fault-helper-error', {
            'os_error', 'file_not_found', 'permission_error', 'import_error',
            'module_not_found', 'value_error', 'type_error', 'other'}),
    }, sort_keys=True))
    assert result['_cleanup_confirmed'] is True
    assert result['exit_code'] == 0 and not result['output_withheld']
    assert int((tmp_path / 'fault-status').read_text()) == expected
    assert forwarded == ([True] if kind == 'handled' else [True, False])


@pytest.mark.parametrize('control', ['bash_builtin', 'native_argv'])
def test_windows_preserves_exception_helper_code_argument(tmp_path, control):
    from agent.vault_backends.project_commands.execution import execute

    # Match the original helper's quoting stressor without executing the payload.
    child = tmp_path / 'fault.py'
    script = ('import subprocess,sys,pathlib; '
              f'p=subprocess.run([sys.executable,{str(child)!r}]); '
              'pathlib.Path("fault-status").write_text(str(p.returncode)); '
              'sys.exit(0 if p.returncode == 94 else 97)')
    if control == 'bash_builtin':
        # No native argv serialization: observe only the outer Bash command leg.
        command = "builtin printf '%s' " + shlex.quote(script) + ' > received-code'
    else:
        (tmp_path / 'expected-code').write_bytes(script.encode('utf-8'))
        (tmp_path / 'argv-probe.py').write_text(
            'import pathlib,sys\n'
            'expected = pathlib.Path("expected-code").read_bytes().decode("utf-8")\n'
            'equal = len(sys.argv) == 2 and sys.argv[1] == expected\n'
            'print("true" if equal else "false", end="")\n',
            encoding='utf-8',
        )
        command = (shlex.quote(sys.executable.replace('\\', '/'))
                   + ' argv-probe.py ' + shlex.quote(script))
    result = execute(command, tmp_path, {}, 20,
                     admission=nullcontext, cancelled=lambda: False)
    if control == 'bash_builtin':
        received = tmp_path / 'received-code'
        text_equal = received.is_file() and received.read_bytes() == script.encode('utf-8')
    else:
        text_equal = result['stdout'] == 'true'
    print(json.dumps({
        'schema': 'windows_argument_fixture_v1', 'control': control,
        'result': {name: result[name] for name in (
            'exit_code', 'timed_out', 'cancelled', 'output_withheld', '_cleanup_confirmed')},
        **_exception_stderr_diagnostic(result['stderr']),
        'text_equal': text_equal,
    }, sort_keys=True))
    assert result['_cleanup_confirmed'] is True
    assert result['exit_code'] == 0
    assert result['timed_out'] is False
    assert result['cancelled'] is False
    assert result['output_withheld'] is False
    assert text_equal


def test_windows_shell_discovery_uses_private_pre_delivery_snapshot(tmp_path, monkeypatch):
    from agent.vault_backends.project_commands.execution import execute, orchestrator

    resolve = orchestrator.managed_shell.bash
    seen = []
    monkeypatch.setenv('PARENT_CREDENTIAL', 'fixture-parent-only')

    def checked(*, probe_env=None):
        assert probe_env is not None
        assert 'TOKEN' not in probe_env and 'PARENT_CREDENTIAL' not in probe_env
        assert Path(probe_env['HOME']).is_dir()
        seen.append(probe_env)
        return resolve(probe_env=probe_env)

    monkeypatch.setattr(orchestrator.managed_shell, 'bash', checked)
    result = execute('printf safe', tmp_path, {'TOKEN': 'fixture-secret'}, 20,
                     admission=nullcontext, cancelled=lambda: False)
    assert result['_cleanup_confirmed'] and result['exit_code'] == 0
    assert len(seen) == 1 and 'TOKEN' not in seen[0]
    assert not Path(seen[0]['HOME']).exists()

def test_windows_unidentified_startup_image_never_executes_command(tmp_path, monkeypatch):
    from agent.vault_backends.project_commands.execution import execute
    from agent.vault_backends.project_commands.execution.windows.events import Events

    loads = []

    def unavailable_image(events, event):
        loads.append(True)
        # Inject absent image identity on actual LOAD events, preserving hFile ownership.
        events.owner.close_handle(event.data.load.file)

    monkeypatch.setattr(Events, 'load', unavailable_image)
    result = execute('echo ran > executed', tmp_path, {'TOKEN': 'fixture-secret'}, 20,
                     admission=nullcontext, cancelled=lambda: False)
    assert loads
    assert not (tmp_path / 'executed').exists()
    assert result['output_withheld'] and result['_cleanup_confirmed'] is False
    assert result['stdout'] == result['stderr'] == ''
