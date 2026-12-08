"""Project-secret broker contracts; fixture credentials only."""
from __future__ import annotations

import threading
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.vault_backends.project_commands.execution import orchestrator
from agent.vault_backends.project_commands.execution.posix import PosixRunner
from agent.vault_backends.project_commands.execution.windows import WindowsRunner

from agent.runtime_scope import bind_profile_scope
from agent.vault_backends import project_access, unlock
from gateway import session_context, session_policy
from gateway.config import Platform
from gateway.session import SessionSource
from gateway.session_authority import LiveSession, SessionAuthority
from gateway.session_local import LocalSessionAdapter
from hermes_cli import projects_db
from hermes_platform.host.facts import os_family
from hermes_platform.resolver import locate_command


@pytest.fixture
def broker(tmp_path, monkeypatch):
    home, workspace = tmp_path / "profile", tmp_path / "project"
    home.mkdir()
    workspace.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(home))
    binary = home / "fixture-bw"
    binary.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
args = [arg for arg in sys.argv[1:] if arg != '--nointeraction']
assert os.environ['BW_SESSION'] == 'fixture-session'
item = {'id':'item-b', 'name':'Fixture Login', 'type':1, 'login':{'password':'fixture-password-canary'}}
organization = Path(__file__).with_suffix('.organization')
if organization.exists(): item['organizationId'] = organization.read_text()
if args == ['status']:
    account = Path(__file__).with_suffix('.account')
    user = account.read_text() if account.exists() else 'fixture-account'
    print(json.dumps({'status':'unlocked', 'userId':user, 'serverUrl':'https://fixture.invalid'}))
elif args[:2] == ['get', 'item']:
    with Path(__file__).with_suffix('.calls').open('a') as calls: calls.write('get\\n')
    print(json.dumps(item))
elif args == ['list', 'items']: print(json.dumps([item]))
elif args[0] == 'list': print('[]')
else: print('complete')
''')
    binary.chmod(0o700)
    if os_family() == 'win32':
        script = binary.with_suffix('.py')
        binary.rename(script)
        binary = binary.with_suffix('.cmd')
        binary.write_text(f'@"{sys.executable}" "%~dp0fixture-bw.py" %*\r\n')
        resolved = locate_command(str(binary)).command
        assert resolved, 'fixture CLI wrapper must resolve as an actual Windows executable'
        binary = Path(resolved[0])
    config = {'vault':{'bitwarden':{'binary_path':str(binary)}},
              'plugins':{'entries':{'trusted':{'settings':{'allow_host_execution':True}}}}}
    home.joinpath('config.yaml').write_text(json.dumps(config))
    with bind_profile_scope(home, hydrate_secrets=False):
        unlock.store_session_token('bitwarden', 'fixture-session')
        with projects_db.connect_closing() as conn:
            project = projects_db.create_project(conn, name='App', folders=[str(workspace)])
        project_access.sync_items({'personal':True,'organization_id':None,'collection_id':None}, selection_supplied=True)
        project_access.set_access(project, 'bw:item-b', True)
        from gateway.config import GatewayConfig
        from gateway.session import SessionStore
        from gateway.session_contract import SessionActor
        from gateway.session_local import stage_local_session
        from persistence_assembly import close_stores_under

        store = SessionStore(home / 'sessions', GatewayConfig())
        runner = SimpleNamespace(session_store=store, adapters={}, _draining=False)
        authority = SessionAuthority(runner, profile_id=str(home), instance_id='fixture', epoch=1,
                                     persistence=store.persistence)
        runner.session_authority = authority
        from gateway.session_authorities import SessionAuthorities
        runner.session_authorities = SessionAuthorities(home)
        runner.session_authorities.add(home, authority)
        adapter = LocalSessionAdapter(authority)
        runner._adapter_for_source = lambda source: adapter
        actor = SessionActor('owner', str(home), frozenset({'session:create'}), 'fixture-transport')
        staged = stage_local_session(authority, actor, {'source':'gui', 'cwd':str(workspace)},
                                     client_local=True, desktop_local=True)
        policy = session_policy.restore_policy(staged['policy'])
        source = SessionSource(platform=Platform.LOCAL, chat_id='fixture-session', user_id='owner')
        authority.sessions['fixture-session'] = LiveSession(source, 'fixture-route')
        adapter.register_source(source)
        adapter.policies[source.chat_id] = policy
        monkeypatch.setattr('gateway.run._gateway_runner_ref', lambda: runner)
        # Canonical guards remain exercised; an existing trusted prompt context is mandatory.
        from tools import terminal_tool
        terminal_tool.set_approval_callback(lambda *args, **kwargs: 'once')
        tokens = session_context.set_session_vars(platform='local', source='gui', session_key='fixture-route',
                                                  session_id='fixture-session', chat_id='fixture-session', cwd=str(workspace))
        try:
            with session_policy.policy_scope(policy, home=home):
                yield SimpleNamespace(home=home, workspace=workspace, project=project, config=config,
                                      authority=authority, adapter=adapter, policy=policy, binary=binary,
                                      runner_type=WindowsRunner if os_family() == 'win32' else PosixRunner)
        finally:
            session_context.clear_session_vars(tokens)
            terminal_tool.set_approval_callback(None)
            unlock.lock()
            close_stores_under(home)


@pytest.fixture(scope='module')
def _cleanup_failure_reports(request):
    from tests.agent.project_commands.native_cleanup_diagnostics import FailureReports

    reports = FailureReports()
    request.config.pluginmanager.register(reports)
    # Keep the reporter installed through the last item's teardown report.
    # A fixture finalizer would unregister it before that report is constructed.
    return reports


@pytest.fixture(autouse=True)
def _observe_native_cleanup(request, monkeypatch, _cleanup_failure_reports):
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics, install

    selected = request.node.name in {
        'test_external_authority_changes_are_polled_without_leaking_results[ttl]',
        'test_windows_broker_revocation_acknowledges_only_after_native_tree_exit[release]',
        'test_windows_cleanup_diagnostics_observes_real_barrier',
    }
    if os_family() == 'win32' and selected:
        diagnostics = Diagnostics()
        _cleanup_failure_reports.entries[request.node.nodeid] = diagnostics
        install(monkeypatch, diagnostics)
        return diagnostics
    return None


@pytest.mark.platforms('windows')
def test_windows_cleanup_diagnostics_observes_real_barrier(broker, _observe_native_cleanup):
    from agent.vault_backends.project_commands import service

    result = service.run_secret_command('trusted', 'printf safe', {'APP_TOKEN': 'bw:item-b'})
    assert result['success'] is True
    snapshot = _observe_native_cleanup.snapshot()
    assert snapshot['first_failure'] is None
    assert snapshot['observer_failures'] == 0
    state = snapshot['state']
    assert state['total'] == state['retained'] == state['continued'] == state['signaled'] >= 1
    assert state['create_events'] == state['exit_events'] == state['retained']
    assert state['active'] == 0 and not state['outstanding'] and not state['owner_failed']
    assert snapshot['counts']['debug_capture:returned'] >= 1
    assert snapshot['counts']['ContinueDebugEvent:true'] >= state['continued']
    assert snapshot['counts']['WaitForSingleObject:signaled'] >= state['signaled']
    assert snapshot['counts']['private_context_enter:returned'] == 1
    assert snapshot['counts']['private_context_exit:returned'] == 1
    assert snapshot['state']['returncode_present'] is True
    assert snapshot['state']['handle_closed'] is True
    assert snapshot['state']['cleanup_confirmed'] is True


def test_native_cleanup_diagnostics_classifies_private_context_cleanup_failure():
    from contextlib import contextmanager
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    sentinel = 'private-path-result-args-error-canary'
    failure = OSError(sentinel)
    result = {'private': sentinel}
    calls = []

    @contextmanager
    def private_context(argument):
        assert argument is result
        calls.append('enter')
        try:
            yield sentinel
        finally:
            calls.append('exit')
            raise failure

    with pytest.raises(OSError) as caught:
        with diagnostics.wrap_context(private_context)(result) as value:
            assert value is sentinel
            calls.append('body')
    assert caught.value is failure
    assert calls == ['enter', 'body', 'exit']
    snapshot = diagnostics.snapshot()
    assert snapshot['first_failure'] == {
        'phase': 'private_context_exit', 'error': 'OSError', 'state': {}}
    assert snapshot['counts'] == {
        'private_context_enter:entered': 1, 'private_context_enter:returned': 1,
        'private_context_exit:entered': 1, 'private_context_exit:raised': 1}
    assert snapshot['observer_failures'] == 0
    assert sentinel not in diagnostics.render()


@pytest.mark.parametrize('body_error', [False, True])
def test_native_cleanup_diagnostics_observes_original_private_directory(body_error):
    from contextlib import nullcontext
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    result = {'_cleanup_confirmed': True}
    failure = RuntimeError('private-directory-body-canary')
    context = diagnostics.wrap_context(orchestrator._private_directory)(result)
    private = None
    with pytest.raises(RuntimeError) if body_error else nullcontext() as caught:
        with context as private:
            assert Path(private).is_dir()
            if body_error:
                raise failure
    if body_error:
        assert caught is not None
        assert caught.value is failure
    assert private is not None
    assert result == {'_cleanup_confirmed': True}
    assert not Path(private).exists()
    snapshot = diagnostics.snapshot()
    assert snapshot['first_failure'] is None
    assert snapshot['counts'] == {
        'private_context_enter:entered': 1, 'private_context_enter:returned': 1,
        'private_context_exit:entered': 1, 'private_context_exit:returned': 1}
    assert private not in diagnostics.render()
    assert str(failure) not in diagnostics.render()


@pytest.mark.parametrize('outcome', ['success', 'body-error', 'suppressed', 'enter-error', 'reraised-body'])
def test_native_cleanup_diagnostics_preserves_private_context_protocol(outcome):
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    sentinel = 'private-context-protocol-canary'
    value = object()
    failure = RuntimeError(sentinel)
    calls = []
    suppression = object() if outcome == 'suppressed' else None

    class PrivateContext:
        def __enter__(self):
            calls.append('enter')
            if outcome == 'enter-error':
                raise failure
            return value

        def __exit__(self, kind, error, traceback):
            calls.append('exit')
            if outcome != 'success':
                assert kind is RuntimeError and error is failure
                assert traceback is failure.__traceback__
            if outcome == 'reraised-body':
                raise error
            return suppression

    context = diagnostics.wrap_context(PrivateContext)()
    if outcome in {'body-error', 'enter-error', 'reraised-body'}:
        with pytest.raises(RuntimeError) as caught:
            with context as entered:
                assert entered is value
                calls.append('body')
                raise failure
        assert caught.value is failure
    else:
        with context as entered:
            assert entered is value
            calls.append('body')
            if outcome == 'suppressed':
                raise failure
    assert calls == (['enter'] if outcome == 'enter-error' else ['enter', 'body', 'exit'])
    snapshot = diagnostics.snapshot()
    if outcome == 'enter-error':
        assert snapshot['first_failure']['phase'] == 'private_context_enter'
        assert 'private_context_exit:entered' not in snapshot['counts']
    else:
        assert snapshot['first_failure'] is None
        assert snapshot['counts']['private_context_exit:entered'] == 1
    # Direct protocol calls must preserve even a non-bool suppression result.
    if outcome == 'suppressed':
        assert context.__exit__(RuntimeError, failure, failure.__traceback__) is suppression
    assert snapshot['observer_failures'] == 0
    assert sentinel not in diagnostics.render()


def test_native_cleanup_diagnostics_preserves_calls_and_first_failure():
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    value = object()
    calls = []

    def real(*args, **kwargs):
        calls.append((args, kwargs))
        return value

    wrapped = diagnostics.wrap('collect', real)
    assert wrapped(value, timeout=3) is value
    assert calls == [((value,), {'timeout': 3})]
    failure = RuntimeError('private-argv-environment-stderr-canary')

    def failed():
        raise failure

    with pytest.raises(RuntimeError) as caught:
        diagnostics.wrap('member_capture', failed)()
    assert caught.value is failure
    first = diagnostics.snapshot()['first_failure']
    with pytest.raises(RuntimeError):
        diagnostics.wrap('runner_finish', failed)()
    assert diagnostics.snapshot()['first_failure'] == first
    assert first['phase'] == 'member_capture'
    assert 'private-argv-environment-stderr-canary' not in diagnostics.render()


def test_native_cleanup_diagnostics_rejects_payloads_and_observer_failures():
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    diagnostics.observe({'retained': 3, 'receiver_failed': False,
                         'argv': 'private-canary', 'total': 'private-canary',
                         'active': True, 'handle_closed': object()})
    diagnostics.failure('private-canary', type('private-canary', (Exception,), {})('private-canary'))
    snapshot = diagnostics.snapshot()
    assert snapshot['state'] == {'retained': 3, 'receiver_failed': False}
    assert snapshot['first_failure']['phase'] == 'other'
    assert snapshot['first_failure']['error'] == 'other'
    assert 'private-canary' not in diagnostics.render()
    value = object()

    def broken_observer(*args):
        raise ValueError('private-canary')

    assert diagnostics.wrap('collect', lambda: value, after=broken_observer)() is value
    assert diagnostics.snapshot()['observer_failures'] == 1
    assert 'private-canary' not in diagnostics.render()


def test_native_cleanup_diagnostics_success_ignores_stale_timeout_error():
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics

    diagnostics = Diagnostics()
    diagnostics.native_result('GetQueuedCompletionStatus', True, 258)
    snapshot = diagnostics.snapshot()
    assert snapshot['counts'] == {'GetQueuedCompletionStatus:true': 1}
    assert snapshot['first_failure'] is None


def test_native_cleanup_diagnostics_api_categories_and_failure_reports():
    from tests.agent.project_commands.native_cleanup_diagnostics import Diagnostics, FailureReports

    diagnostics = Diagnostics()
    diagnostics.native_result('OpenProcess', 918273645, 0)
    diagnostics.native_result('WaitForSingleObject', 0, 6)
    diagnostics.native_result('GetQueuedCompletionStatus', 0, 258)
    diagnostics.native_result('QueryInformationJobObject', 0, 234)
    assert diagnostics.snapshot()['first_failure'] is None
    diagnostics.observe({'retained': 2})
    diagnostics.native_result('WaitForSingleObject', 0xFFFFFFFF, 6)
    diagnostics.observe({'retained': 0})
    diagnostics.native_result('CloseHandle', 0, 918273645)
    snapshot = diagnostics.snapshot()
    assert snapshot['first_failure']['phase'] == 'WaitForSingleObject'
    assert snapshot['first_failure']['api_outcome'] == 'failed'
    assert snapshot['first_failure']['winerror'] == 6
    assert snapshot['first_failure']['state'] == {'retained': 2}
    assert snapshot['counts']['WaitForSingleObject:winerror:6'] == 1
    assert snapshot['counts']['CloseHandle:winerror:other'] == 1
    assert '918273645' not in diagnostics.render()
    reports = FailureReports()
    reports.entries['case'] = diagnostics
    item = SimpleNamespace(nodeid='case')
    for failed in (False, True):
        report = SimpleNamespace(failed=failed, sections=[])
        hook = reports.pytest_runtest_makereport(item, None)
        next(hook)
        with pytest.raises(StopIteration):
            hook.send(SimpleNamespace(get_result=lambda: report))
        assert len(report.sections) == int(failed)
        if failed:
            assert report.sections == [('Native cleanup diagnostics (sanitized)', diagnostics.render())]


@pytest.mark.parametrize('source', ['gui', 'tui'])
@pytest.mark.parametrize('recorded_only', [False, True])
def test_remote_native_label_without_client_env_denied_before_raw_fetch(broker, source, recorded_only):
    from agent.vault_backends.project_commands import service

    remote = session_policy.build_policy({'source': source, 'cwd': str(broker.workspace)},
                                         broker.config, client_local=False)
    assert not remote.client_env_remote  # No environment is not proof of locality.
    broker.adapter.policies['fixture-session'] = remote
    with session_policy.policy_scope(broker.policy if recorded_only else remote, home=broker.home):
        listed = service.list_project_secrets('trusted')
        result = service.run_secret_command('trusted', 'true', {'APP_TOKEN': 'bw:item-b'})
    assert not listed['success']
    assert not result['success']
    assert not broker.binary.with_suffix('.calls').exists()


def test_real_fixture_secret_command_is_output_blind_and_lists_metadata(broker):
    from agent.vault_backends.project_commands import service

    listed = service.list_project_secrets('trusted')
    assert listed == {'success':True, 'items':[{'id':'bw:item-b','label':'Fixture Login','kind':'login'}]}
    result = service.run_secret_command('trusted', 'test "$APP_TOKEN" = fixture-password-canary; printf "$APP_TOKEN"',
                                        {'APP_TOKEN':'bw:item-b'})
    assert result['success'] and result['exit_code'] == 0
    assert result['stderr'] == ''
    assert 'fixture-password-canary' not in result['stdout']
    assert 'fixture-password-canary' not in json.dumps(result)


@pytest.mark.parametrize('denial', ['sandbox', 'optout', 'remote', 'delegated', 'missing_callback', 'denied_guard', 'session_gone', 'outside', 'reserved', 'locale', 'timezone', 'all_refs'])
def test_denials_happen_before_any_raw_fetch(broker, monkeypatch, denial):
    from agent.vault_backends.project_commands import service
    from agent.delegation_context import delegated_child_context
    from contextlib import nullcontext
    from tools import terminal_tool

    settings = broker.config['plugins']['entries']['trusted']['settings']
    bindings, workdir = {'APP_TOKEN':'bw:item-b'}, None
    mutations = {
        'sandbox': lambda: settings.update(require_sandbox=True),
        'optout': lambda: settings.update(allow_host_execution=False),
        'remote': lambda: broker.config.update(terminal={'backend':'ssh'}),
        'missing_callback': lambda: terminal_tool.set_approval_callback(None),
        'denied_guard': lambda: monkeypatch.setattr(terminal_tool, '_check_all_guards', lambda *args, **kwargs: {'approved':False}),
        'session_gone': broker.authority.sessions.clear,
        'all_refs': lambda: bindings.update(OTHER_TOKEN='bw:ungranted'),
    }
    if denial in mutations:
        mutations[denial]()
    if denial == 'outside':
        workdir = broker.home
    if denial == 'reserved':
        bindings = {'BASH_ENV':'bw:item-b'}
    if denial == 'locale':
        bindings = {'LANG':'bw:item-b'}
    if denial == 'timezone':
        bindings = {'TZ':'bw:item-b'}
    broker.home.joinpath('config.yaml').write_text(json.dumps(broker.config))
    with delegated_child_context() if denial == 'delegated' else nullcontext():
        answer = service.run_secret_command('trusted', 'true', bindings, workdir=workdir)
    assert not answer['success']
    assert not broker.binary.with_suffix('.calls').exists()


def test_canonical_gateway_notifier_without_cli_callback_can_authorize(broker):
    from approval import gate
    from agent.vault_backends.project_commands import service
    from tools import terminal_tool

    broker.config['approvals'] = {'mode': 'manual'}
    broker.home.joinpath('config.yaml').write_text(json.dumps(broker.config))
    terminal_tool.set_approval_callback(None)
    prompted = threading.Event()

    def approve(data):
        prompted.set()
        gate.resolve_gateway_approval('fixture-route', 'once')

    gate.register_gateway_notify('fixture-route', approve)
    try:
        result = service.run_secret_command(
            'trusted', 'rm -rf discard; test -n "$APP_TOKEN"', {'APP_TOKEN': 'bw:item-b'})
        assert result['success'] and result['exit_code'] == 0
        assert prompted.is_set()
    finally:
        gate.unregister_gateway_notify('fixture-route')


def test_post_execution_capture_failure_never_reports_success(broker, monkeypatch):
    from agent.vault_backends.project_commands import execution, service

    def failed_filter(*args):
        raise RuntimeError('fixture-password-canary')

    monkeypatch.setattr(orchestrator.Redactor, 'scrub', failed_filter)
    result = service.run_secret_command('trusted', 'printf "$APP_TOKEN"', {'APP_TOKEN': 'bw:item-b'})
    assert result['output_withheld'] and result['stdout'] == '' and result['stderr'] == ''
    assert result['success'] is False
    assert 'fixture-password-canary' not in json.dumps(result)


@pytest.mark.parametrize('mutation', ['lock', 'release', 'revoke', 'source', 'archive', 'delete', 'reunlock', 'store'])
def test_mutators_wait_for_running_command_cleanup(broker, monkeypatch, mutation):
    from agent.vault_backends.project_commands import execution, service
    from tools.context import propagate_context_to_thread

    started, cleaned = threading.Event(), threading.Event()
    collect = broker.runner_type.collect

    def watching(*args, **kwargs):
        started.set()
        try:
            return collect(*args, **kwargs)
        finally:
            cleaned.set()

    monkeypatch.setattr(broker.runner_type, 'collect', watching)
    answers = []
    worker = threading.Thread(target=propagate_context_to_thread(lambda: answers.append(
        service.run_secret_command('trusted', 'sleep 30', {'APP_TOKEN':'bw:item-b'}, timeout=3))))
    worker.start()
    assert started.wait(5)
    def change_project(operation):
        with projects_db.connect_closing() as conn:
            operation(conn, broker.project)
    actions = {
        'lock': lambda: unlock.lock('bitwarden'),
        'release': lambda: unlock.release_session('fixture-session'),
        'revoke': lambda: project_access.set_access(broker.project, 'bw:item-b', False),
        'source': lambda: project_access.sync_items(None, selection_supplied=True),
        'archive': lambda: change_project(projects_db.archive_project),
        'delete': lambda: change_project(projects_db.delete_project),
        'reunlock': lambda: unlock.store_session_token('bitwarden', 'fixture-session',
                                                      unlock.begin_unlock('bitwarden')),
        'store': lambda: unlock.store_session_token('bitwarden', 'fixture-session'),
    }
    committed = actions[mutation]()
    if mutation in {'reunlock', 'store'}:
        assert committed is True
    acknowledged_after_cleanup = cleaned.is_set()
    worker.join(10)
    assert acknowledged_after_cleanup
    assert not worker.is_alive()
    assert answers[0]['cancelled'] and not answers[0]['success']


def test_live_account_change_cancels_without_waiting_for_command_timeout(broker, monkeypatch):
    from agent.vault_backends.project_commands import execution, service
    from tools.context import propagate_context_to_thread

    started, cleaned = threading.Event(), threading.Event()
    collect = broker.runner_type.collect
    def watching(*args, **kwargs):
        started.set()
        try:
            return collect(*args, **kwargs)
        finally:
            cleaned.set()
    monkeypatch.setattr(broker.runner_type, 'collect', watching)
    answers = []
    worker = threading.Thread(target=propagate_context_to_thread(lambda: answers.append(
        service.run_secret_command('trusted', 'sleep 30', {'APP_TOKEN':'bw:item-b'}, timeout=8))))
    worker.start()
    assert started.wait(5)
    broker.binary.with_suffix('.account').write_text('other-account')
    cancelled_promptly = cleaned.wait(3)
    worker.join(12)
    assert cancelled_promptly
    assert answers[0]['cancelled'] and not answers[0]['success']


def test_item_source_move_after_fetch_is_denied_at_admission(broker, monkeypatch):
    from agent.vault_backends.project_commands import authority, service
    fetched = authority.password
    def moved(*args):
        value = fetched(*args)
        broker.binary.with_suffix('.organization').write_text('other-org')
        return value
    monkeypatch.setattr(authority, 'password', moved)
    marker = broker.workspace / 'must-not-run'
    answer = service.run_secret_command('trusted', f'touch {marker}', {'APP_TOKEN':'bw:item-b'})
    assert not answer['success']
    assert not marker.exists()


def test_replaced_live_session_during_fetch_never_spawns(broker, monkeypatch):
    from agent.vault_backends.project_commands import authority, service
    fetched = authority.password
    def replaced(*args):
        value = fetched(*args)
        previous = broker.authority.sessions['fixture-session']
        broker.authority.sessions['fixture-session'] = LiveSession(previous.source, previous.route)
        return value
    monkeypatch.setattr(authority, 'password', replaced)
    marker = broker.workspace / 'must-not-run'
    answer = service.run_secret_command('trusted', f'touch {marker}', {'APP_TOKEN':'bw:item-b'})
    assert not answer['success']
    assert not marker.exists()


def test_discovered_plugin_runs_real_broker_fixture_cli_and_host_process(broker, monkeypatch, tmp_path):
    from hermes_cli.plugins import PluginManager
    from tests.hermes_cli.test_plugin_project_commands import PLUGIN
    from tools.registry import registry

    plugin = broker.home / 'plugins' / 'trusted'
    plugin.mkdir(parents=True)
    plugin.joinpath('plugin.yaml').write_text('name: trusted\nversion: 0.1.0\n')
    plugin.joinpath('__init__.py').write_text(PLUGIN)
    broker.config['plugins']['enabled'] = ['trusted']
    broker.home.joinpath('config.yaml').write_text(json.dumps(broker.config))
    bundled = tmp_path / 'bundled'
    bundled.mkdir()
    monkeypatch.setenv('HERMES_BUNDLED_PLUGINS', str(bundled))
    manager = PluginManager()
    manager.discover_and_load()
    try:
        assert manager._plugins['trusted'].error is None
        listing = registry.get_entry('fixture_project_secrets', scope=manager.scope_key)
        command = registry.get_entry('fixture_secure_bash', scope=manager.scope_key)
        assert listing is not None and command is not None
        listed = json.loads(listing.handler({}))
        assert listed['success'] and listed['items'][0]['id'] == 'bw:item-b'
        result = json.loads(command.handler({'command':'test -n "$APP_TOKEN"; printf "$APP_TOKEN"',
                                             'bindings':{'APP_TOKEN':'bw:item-b'}}))
        assert result['success'] and result['exit_code'] == 0
        assert 'fixture-password-canary' not in json.dumps(result)
    finally:
        manager.unload()


@pytest.mark.parametrize('with_generation', [False, True])
def test_successful_reunlock_invalidates_fetched_admission_proof(broker, monkeypatch, with_generation):
    from agent.vault_backends.project_commands import authority, service

    fetched = authority.password
    replaced = threading.Event()

    def replace_after_fetch(*args):
        value = fetched(*args)
        if not replaced.is_set():
            generation = unlock.begin_unlock('bitwarden') if with_generation else None
            assert unlock.store_session_token('bitwarden', 'fixture-session', generation)
            replaced.set()
        return value

    monkeypatch.setattr(authority, 'password', replace_after_fetch)
    marker = broker.workspace / 'must-not-run'
    answer = service.run_secret_command('trusted', f'touch {marker}', {'APP_TOKEN': 'bw:item-b'})
    assert replaced.is_set()
    assert not answer['success']
    assert not marker.exists()


def test_admission_race_revoke_after_fetch_never_spawns(broker, monkeypatch):
    from agent.vault_backends.project_commands import authority, service
    fetched = authority.password
    def revoked(*args):
        value = fetched(*args)
        project_access.set_access(broker.project, 'bw:item-b', False)
        project_access.set_access(broker.project, 'bw:item-b', True)
        return value
    monkeypatch.setattr(authority, 'password', revoked)
    marker = broker.workspace / 'must-not-run'
    answer = service.run_secret_command('trusted', f'touch {marker}', {'APP_TOKEN':'bw:item-b'})
    assert not answer['success']
    assert not marker.exists()


@pytest.mark.platforms('posix')
@pytest.mark.filterwarnings('ignore:This process.*multi-threaded:DeprecationWarning')
def test_fork_does_not_inherit_admission_authority(broker):
    import os
    from agent.vault_backends.project_commands import leases

    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            leases.for_home(broker.home)
        except ValueError:
            os.write(writer, b'denied')
        else:
            os.write(writer, b'allowed')
        os._exit(0)
    os.close(writer)
    answer = os.read(reader, 16)
    os.close(reader)
    os.waitpid(child, 0)
    assert answer == b'denied'


def test_local_route_uses_chat_id_not_logical_agent_session_id(broker):
    from agent.vault_backends.project_commands import service
    with session_context.scoped_current_session_id('logical-agent-session'):
        assert service.list_project_secrets('trusted')['success']


def test_detached_fork_cannot_borrow_parent_scope(broker):
    from agent.turn_facade import bind_detached_fork_origin
    from agent.vault_backends.project_commands import service
    with bind_detached_fork_origin('plugin_fork:fixture'):
        assert not service.list_project_secrets('trusted')['success']
        assert not service.run_secret_command('trusted', 'true', {'APP_TOKEN':'bw:item-b'})['success']
    assert not broker.binary.with_suffix('.calls').exists()


def test_unavailable_config_backend_is_fixed_safe_error(monkeypatch):
    from agent.vault_backends.project_commands import scope, service
    from hermes_cli.config_backend import ConfigBackendUnavailable
    def fail(*args, **kwargs):
        raise ConfigBackendUnavailable('private-config-canary')
    monkeypatch.setattr(scope, 'resolve', fail)
    result = service.run_secret_command('trusted', 'true', {'APP_TOKEN':'bw:item-b'})
    assert not result['success'] and 'private-config-canary' not in json.dumps(result)
    assert not service.list_project_secrets('trusted')['success']


@pytest.mark.parametrize('change', ['database', 'ttl', 'interrupt', 'session'])
def test_external_authority_changes_are_polled_without_leaking_results(broker, monkeypatch, change):
    from agent.vault_backends.project_commands import execution, service
    from tools import context

    collect = broker.runner_type.collect
    def changed(process, timeout, cancelled, result):
        actions = {
            'database': lambda: _delete_grant(),
            'ttl': lambda: monkeypatch.setattr(unlock, '_IDLE_TTL_S', 0),
            'interrupt': lambda: context.set_interrupt(True),
            'session': broker.authority.sessions.clear,
        }
        def _delete_grant():
            with projects_db.connect_closing() as conn:
                conn.execute('DELETE FROM bitwarden_project_grants')
                conn.commit()
        actions[change]()
        return collect(process, timeout, cancelled, result)
    monkeypatch.setattr(broker.runner_type, 'collect', changed)
    try:
        answer = service.run_secret_command('trusted', 'sleep 30', {'APP_TOKEN':'bw:item-b'}, timeout=3)
    finally:
        context.set_interrupt(False)
    assert answer['cancelled'] and not answer['success']
    assert answer['stdout'] == answer['stderr'] == ''


def test_native_gateway_without_ambient_scope_lists_granted_metadata(broker, monkeypatch):
    from agent.vault_backends.project_commands import scope, service

    monkeypatch.setattr(scope, 'current_scope', lambda: None)
    result = service.list_project_secrets('trusted')
    assert result['success'] is True
    assert result['items'][0]['id'] == 'bw:item-b'
    assert 'fixture-password-canary' not in json.dumps(result)


def test_metadata_denial_reports_only_a_fixed_scope_reason(monkeypatch):
    from agent.vault_backends.project_commands import scope, service

    monkeypatch.setattr(scope, 'current_scope', lambda: None)
    result = service.list_project_secrets('trusted')
    assert result['success'] is False and result['items'] == []
    assert result['reason'] == 'native_desktop_policy_required'
    assert result['error'].startswith('Secret command denied;')


def test_unbound_environment_ids_never_authorize(monkeypatch):
    from agent.vault_backends.project_commands import service

    monkeypatch.setenv('HERMES_SESSION_ID', 'forged')
    assert not service.list_project_secrets('trusted')['success']
    assert not service.run_secret_command('trusted', 'true', {'TOKEN':'bw:item-b'})['success']


def test_revocation_fences_admission_and_waits_for_cleanup(tmp_path):
    from agent.vault_backends.project_commands import leases

    registry = leases.for_home(tmp_path)
    lease = leases.Lease("session")
    admitted, finish, acknowledged = threading.Event(), threading.Event(), threading.Event()

    def worker():
        with registry.guard:
            registry.add(lease)
            admitted.set()
        assert lease.cancel.wait(5)
        assert finish.wait(5)
        lease.cleanup_confirmed = True
        lease.done.set()

    def revoke():
        with registry.revoking():
            acknowledged.set()

    execution = threading.Thread(target=worker)
    execution.start()
    assert admitted.wait(5)
    revoker = threading.Thread(target=revoke)
    revoker.start()
    assert lease.cancel.wait(5)
    assert not acknowledged.is_set()
    finish.set()
    execution.join(5)
    revoker.join(5)
    assert acknowledged.is_set()
    assert not execution.is_alive() and not revoker.is_alive()


def test_profile_revocation_does_not_cancel_other_home(tmp_path):
    from agent.vault_backends.project_commands import leases

    first, second = leases.for_home(tmp_path / "one"), leases.for_home(tmp_path / "two")
    lease = leases.Lease("session")
    with second.guard:
        second.add(lease)
    with first.revoking():
        pass
    assert not lease.cancel.is_set()
    lease.cleanup_confirmed = True
    lease.done.set()


def test_unconfirmed_cleanup_refuses_mutation_and_future_admission_without_hanging():
    from agent.vault_backends.project_commands import leases

    registry = leases.Registry()
    lease = leases.Lease("session")
    registry.add(lease)
    lease.cleanup_confirmed = False
    lease.done.set()
    for _ in range(2):
        with pytest.raises(RuntimeError, match="^Secret command cleanup unconfirmed\\.$"):
            with registry.revoking():
                pytest.fail("Unsafe cleanup must not acknowledge a mutation")
        with pytest.raises(RuntimeError, match="^Secret command cleanup unconfirmed\\.$"):
            registry.add(leases.Lease("new-session"))


def test_unconfirmed_executor_result_can_never_report_success(broker, monkeypatch):
    from agent.vault_backends.project_commands import execution, leases, service

    execute = execution.execute

    def lost_confirmation(*args, **kwargs):
        result = execute(*args, **kwargs)
        result['_cleanup_confirmed'] = False
        return result

    monkeypatch.setattr(execution, 'execute', lost_confirmation)
    registry = leases.for_home(broker.home)
    try:
        result = service.run_secret_command('trusted', 'printf safe', {'APP_TOKEN': 'bw:item-b'})
        assert result['success'] is False
        assert result['output_withheld'] and result['stdout'] == result['stderr'] == ''
    finally:
        for lease in registry._leases:
            lease.cleanup_confirmed = True


def test_cleanup_status_is_internal_and_failure_fences_revocation(broker, monkeypatch):
    from agent.vault_backends.project_commands import execution, leases, service

    finish = broker.runner_type.finish

    def unconfirmed(process):
        finish(process)
        raise RuntimeError("fixture-password-canary")

    monkeypatch.setattr(broker.runner_type, "finish", unconfirmed)
    registry = leases.for_home(broker.home)
    try:
        result = service.run_secret_command("trusted", "true", {"APP_TOKEN": "bw:item-b"})
        assert result["success"] is False
        assert not any(key.startswith("_") for key in result)
        assert "fixture-password-canary" not in json.dumps(result)
        with pytest.raises(RuntimeError, match="^Secret command cleanup unconfirmed\\.$"):
            project_access.set_access(broker.project, "bw:item-b", False)
    finally:
        # The injected failure followed real cleanup; permit fixture teardown.
        for lease in registry._leases:
            lease.cleanup_confirmed = True


@pytest.mark.platforms('windows')
@pytest.mark.parametrize('mutation', ['revoke', 'lock', 'reunlock', 'release'])
def test_windows_broker_revocation_acknowledges_only_after_native_tree_exit(broker, monkeypatch, mutation):
    from agent.vault_backends.project_commands import service
    from agent.vault_backends.project_commands.execution.windows import WindowsRunner
    from tests.agent.project_commands.test_windows_execution import tree_command, assert_dead
    from tests.waiting import wait_until
    from tools.context import propagate_context_to_thread

    cleanup_started, allow_cleanup = threading.Event(), threading.Event()
    finish = WindowsRunner.finish

    def paused_finish(runner):
        cleanup_started.set()
        assert allow_cleanup.wait(10)
        finish(runner)

    monkeypatch.setattr(WindowsRunner, 'finish', paused_finish)
    answers, changes = [], []
    command = tree_command(broker.workspace)
    worker = threading.Thread(target=propagate_context_to_thread(lambda: answers.append(
        service.run_secret_command('trusted', command, {'APP_TOKEN': 'bw:item-b'}, timeout=30))))
    actions = {
        'revoke': lambda: project_access.set_access(broker.project, 'bw:item-b', False),
        'lock': lambda: unlock.lock('bitwarden'),
        'reunlock': lambda: unlock.store_session_token('bitwarden', 'fixture-session', unlock.begin_unlock('bitwarden')),
        'release': lambda: unlock.release_session('fixture-session'),
    }

    def mutate():
        actions[mutation]()
        assert_dead(broker.workspace)
        changes.append('acknowledged')

    revoker = threading.Thread(target=propagate_context_to_thread(mutate))
    worker.start()
    try:
        assert wait_until(lambda: (broker.workspace / 'ready').exists(), timeout=15)
        revoker.start()
        assert cleanup_started.wait(10)
        assert not changes
        allow_cleanup.set()
        worker.join(15)
        revoker.join(15)
        assert not worker.is_alive() and not revoker.is_alive()
        assert changes == ['acknowledged']
        assert answers[0]['cancelled'] and not answers[0]['success']
        assert not any(key.startswith('_') for key in answers[0])
        assert 'fixture-password-canary' not in json.dumps(answers)
    finally:
        allow_cleanup.set()
        worker.join(35)
        if revoker.ident is not None:
            revoker.join(15)


@pytest.mark.platforms('windows')
@pytest.mark.parametrize('name', ['SYSTEMROOT', 'COMSPEC', 'USERPROFILE', 'APPDATA', 'MSYS2_ENV_CONV_EXCL'])
def test_windows_reserved_bindings_never_fetch_from_fixture_vault(broker, name):
    from agent.vault_backends.project_commands import service

    result = service.run_secret_command('trusted', 'echo never', {name: 'bw:item-b'})
    assert not result['success']
    assert not broker.binary.with_suffix('.calls').exists()


@pytest.mark.platforms('windows')
def test_windows_failed_job_drain_refuses_revocation_ack(broker, monkeypatch, caplog):
    from agent.vault_backends.project_commands import leases, service
    from agent.vault_backends.project_commands.execution.windows import WindowsRunner

    stop = WindowsRunner._stop

    def unconfirmed(runner):
        stop(runner)
        raise OSError('fixture-password-canary')

    monkeypatch.setattr(WindowsRunner, '_stop', unconfirmed)
    registry = leases.for_home(broker.home)
    try:
        result = service.run_secret_command('trusted', 'printf "%s" "$APP_TOKEN"', {'APP_TOKEN': 'bw:item-b'})
        assert not result['success'] and result['output_withheld']
        assert not any(key.startswith('_') for key in result)
        assert 'fixture-password-canary' not in repr(result) + caplog.text
        with pytest.raises(RuntimeError, match='^Secret command cleanup unconfirmed\\.$'):
            project_access.set_access(broker.project, 'bw:item-b', False)
    finally:
        # The real job barrier ran before the injected error, so fixture cleanup is safe.
        for lease in registry._leases:
            lease.cleanup_confirmed = True


@pytest.mark.platforms('windows')
def test_windows_real_fixture_cli_authority_and_output_redaction(broker):
    test_real_fixture_secret_command_is_output_blind_and_lists_metadata(broker)