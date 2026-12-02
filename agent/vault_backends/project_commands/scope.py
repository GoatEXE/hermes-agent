"""Server-derived local session/project scope; callers never choose an identity."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from agent.delegation_context import is_delegated_child_process_context
from agent.runtime_session_store import is_worker_process
from agent.turn_facade import detached_fork_origin
from gateway import run as gateway_runtime
from gateway.config import Platform
from gateway.session_authorities import authority_for_home
from gateway.session_context import bound_session_env, bound_session_key
from gateway.session_local import LocalSessionAdapter
from gateway.session_policy import LOCAL_DESKTOP_CHAT, LocalSessionPolicy, active_policy
from hermes_cli import projects_db
from hermes_cli.config_effective import load_user_config_effective
from hermes_cli.profiles_run_elsewhere import home_runs_elsewhere
from hermes_constants import get_hermes_home
from hermes_scope import current_scope
from terminal_backends.terminal_scope import TerminalPolicyRefusal, get_terminal_scope


class ScopeRefusal(ValueError):
    """A fixed internal reason, never exception text or caller/vault data."""

    def __init__(self, reason: str):
        super().__init__('Secret command denied')
        self.reason = reason


@dataclass(frozen=True)
class CommandScope:
    home: Path
    session_id: str
    route: str
    project_id: str
    workspace: Path
    workdir: Path
    authority: object
    live: object


def _local_policy(home: Path) -> LocalSessionPolicy:
    scope = current_scope()
    # Native gateway turns can carry policy/session bindings without an ambient Scope.
    # Those owner-owned bindings are validated below; a present foreign scope still refuses.
    if ((scope is not None and (not scope.is_local or Path(scope.agent).resolve() != home))
            or home_runs_elsewhere(home)):
        raise ScopeRefusal('profile_scope_mismatch')
    if is_delegated_child_process_context() or is_worker_process() or detached_fork_origin():
        raise ScopeRefusal('unsupported_execution_context')
    policy, terminal = active_policy(), get_terminal_scope()
    # Surface labels and an absent client environment carry no locality proof. Only
    # the gateway's native Desktop creation path records this owner-owned stamp.
    if (not isinstance(policy, LocalSessionPolicy) or policy.source != 'gui'
            or json.loads(policy.config_json).get(LOCAL_DESKTOP_CHAT) is not True
            or policy.client_env_remote or policy.safe_mode or policy.ignore_user_config
            or terminal is None or isinstance(terminal, TerminalPolicyRefusal)):
        raise ScopeRefusal('native_desktop_policy_required')
    if (terminal.get('TERMINAL_ENV', 'local') != 'local'
            or json.loads(policy.terminal_json).get('TERMINAL_ENV', 'local') != 'local'):
        raise ScopeRefusal('local_terminal_required')
    return policy


def _plugin_optin(home: Path, plugin_id: str) -> None:
    config = load_user_config_effective(home / 'config.yaml', fail_closed=True)
    plugins = config.get('plugins', {})
    settings = plugins.get('entries', {}).get(plugin_id, {}).get('settings', {})
    if (settings.get('allow_host_execution') is not True or settings.get('require_sandbox', False) is not False
            or plugins.get('isolation', 'in_process') != 'in_process'
            or config.get('terminal', {}).get('backend', 'local') != 'local'):
        raise ScopeRefusal('plugin_policy_denied')


def _local_session(home: Path, policy: LocalSessionPolicy):
    session_id, route = bound_session_env('HERMES_SESSION_CHAT_ID'), bound_session_key()
    if (not session_id or not route or bound_session_env('HERMES_SESSION_PLATFORM') != 'local'
            or bound_session_env('HERMES_CRON_SESSION') == '1'):
        raise ScopeRefusal('session_context_missing')
    runner = gateway_runtime._gateway_runner_ref()
    if runner is None:
        raise ScopeRefusal('gateway_owner_missing')
    authority = authority_for_home(runner, home)
    if authority is None or authority.retiring or authority.retired:
        raise ScopeRefusal('session_authority_missing')
    live = authority.sessions.get(session_id)
    if (live is None or live.route != route or live.source.platform != Platform.LOCAL
            or live.source.chat_id != session_id):
        raise ScopeRefusal('session_binding_mismatch')
    adapter = runner._adapter_for_source(live.source)
    if not isinstance(adapter, LocalSessionAdapter) or not adapter.authorize_source(live.source):
        raise ScopeRefusal('session_source_unauthorized')
    recorded = adapter.policies.get(session_id)
    if (recorded is None or recorded.cwd != policy.cwd or recorded.source != policy.source
            or json.loads(recorded.config_json).get(LOCAL_DESKTOP_CHAT) is not True
            or recorded.client_env_remote or recorded.terminal_json != policy.terminal_json):
        raise ScopeRefusal('recorded_policy_mismatch')
    return session_id, route, authority, live


def _project_workspace(policy: LocalSessionPolicy, workdir):
    workspace = Path(policy.cwd).resolve(strict=True)
    if not workspace.is_dir() or not Path(policy.cwd).is_absolute():
        raise ValueError("Secret command denied")
    with projects_db.connect_closing() as conn:
        project = projects_db.project_for_path(conn, str(workspace), include_archived=True)
    if project is None or project.archived:
        raise ScopeRefusal('project_unmapped_or_archived')
    folders = [Path(folder.path).resolve(strict=True) for folder in project.folders]
    roots = [folder for folder in folders if workspace.is_relative_to(folder)]
    target = workspace if workdir is None else Path(workdir)
    target = (workspace / target).resolve(strict=True) if not target.is_absolute() else target.resolve(strict=True)
    if not target.is_dir() or not any(target.is_relative_to(root) for root in roots):
        raise ValueError("Secret command denied")
    return project.id, workspace, target


def resolve(plugin_id: str, workdir=None) -> CommandScope:
    home = get_hermes_home().resolve()
    policy = _local_policy(home)
    _plugin_optin(home, plugin_id)
    session_id, route, authority, live = _local_session(home, policy)
    project_id, workspace, target = _project_workspace(policy, workdir)
    return CommandScope(home, session_id, route, project_id, workspace, target, authority, live)


def check(expected: CommandScope, plugin_id: str) -> None:
    actual = resolve(plugin_id, expected.workdir)
    if actual != expected or actual.live is not expected.live or actual.authority is not expected.authority:
        raise ValueError("Secret command denied")
