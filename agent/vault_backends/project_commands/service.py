"""Opt-in local host secret commands, without OS containment or raw output.

The broker authorizes all bindings before fetching any password; the executor
alone owns process-group cleanup. No DB transaction spans CLI calls or cleanup.
"""
from __future__ import annotations

import math
import re
import time
from contextlib import contextmanager

from agent.vault_backends.project_access import _backend, _connection
from agent.vault_backends.project_commands import authority, execution, leases, scope
from approval import gate as command_approval
from hermes_cli.config_backend import ConfigBackendUnavailable
from tools import context, terminal_tool

_DENIED = 'Secret command denied; check local session, plugin opt-in, project access, source, and unlock state'
_RESERVED = {'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'TZ', 'SHELL', 'PWD', 'OLDPWD', 'ENV', 'IFS', 'CDPATH',
             'SHELLOPTS', 'BASHOPTS', 'PS4', 'GLOBIGNORE', 'ZDOTDIR', 'PROMPT_COMMAND', 'SUDO_ASKPASS',
             'SSH_ASKPASS', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_OPTIONS', 'PERL5OPT', 'RUBYOPT'}
_PREFIXES = ('BASH', 'BW', 'OP_', 'LD', 'DYLD', 'PYTHON', 'TMP', 'TEMP', 'HERMES', 'XDG_', 'GIT_', 'LC_', 'ZSH')


def _bindings(bindings) -> dict[str, str]:
    if not isinstance(bindings, dict) or not 1 <= len(bindings) <= 8:
        raise ValueError(_DENIED)
    for name, handle in bindings.items():
        if (not isinstance(name, str) or re.fullmatch(r'[A-Z][A-Z0-9_]{0,63}', name) is None
                or name in _RESERVED or name.startswith(_PREFIXES)
                or not isinstance(handle, str) or re.fullmatch(r'bw:[A-Za-z0-9][A-Za-z0-9_-]*', handle) is None):
            raise ValueError(_DENIED)
    return dict(bindings)


def list_project_secrets(plugin_id) -> dict:
    stage = 'session_scope'
    try:
        bound = scope.resolve(plugin_id)
        stage = 'vault_unlock'
        with leases.for_home(bound.home).guard:
            backend = _backend()
            if not backend.is_unlocked():
                raise ValueError(_DENIED)
            with _connection() as conn:
                items = [dict(row) for row in conn.execute(
                    "SELECT b.id,b.label,b.kind FROM bitwarden_items b JOIN bitwarden_project_grants g ON b.id=g.item_id "
                    "WHERE g.project_id=? AND b.kind='login' ORDER BY b.id", (bound.project_id,))]
            stage = 'vault_authority'
            for item in items:
                proof = authority.snapshot(bound.project_id, item['id'])
                authority.check(bound.project_id, item['id'], proof)
            scope.check(bound, plugin_id)
            return {'success': True, 'items': items}
    except scope.ScopeRefusal as refusal:
        return {'success': False, 'items': [], 'error': _DENIED, 'reason': refusal.reason}
    except (Exception, ConfigBackendUnavailable):  # health: allow BLE001 -- Privacy boundary: CLI exceptions and tracebacks can contain credentials; return fixed text only.
        return {'success': False, 'items': [], 'error': _DENIED, 'reason': stage}


def _denied(*, cancelled=False) -> dict:
    return {'success': False, 'exit_code': None, 'timed_out': False, 'cancelled': cancelled,
            'output_withheld': True, 'stdout': '', 'stderr': '', 'error': _DENIED}


def run_secret_command(plugin_id, command, bindings, *, workdir=None, timeout=30) -> dict:
    deliveries: dict[str, str] = {}
    lease = None
    try:
        refs = _bindings(bindings)
        if (not isinstance(command, str) or not command.strip() or '\0' in command or len(command) > 32768
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 60):
            raise ValueError(_DENIED)
        bound = scope.resolve(plugin_id, workdir)
        registry = leases.for_home(bound.home)
        with registry.guard:
            generation = registry.generation
        # Native gateway turns use route-bound notifiers, not the CLI's thread-local callback.
        if (context.is_interrupted() or (terminal_tool._get_approval_callback() is None
                and command_approval._gateway_notify_cb(bound.route) is None)):
            raise ValueError(_DENIED)
        guarded = terminal_tool._check_all_guards(command, 'local', has_host_access=True)
        if guarded.get('approved') is not True:
            raise ValueError(_DENIED)
        proofs = {handle: authority.snapshot(bound.project_id, handle) for handle in refs.values()}
        for handle, proof in proofs.items():
            authority.check(bound.project_id, handle, proof)
        backend = _backend()
        for name, handle in refs.items():
            scope.check(bound, plugin_id)
            authority.check(bound.project_id, handle, proofs[handle])
            deliveries[name] = authority.password(backend, handle, proofs[handle].selection)
            authority.check(bound.project_id, handle, proofs[handle])
        registry, lease = leases.for_home(bound.home), leases.Lease(bound.session_id)

        def recheck(*, live=True):
            scope.check(bound, plugin_id)
            for handle, proof in proofs.items():
                authority.check(bound.project_id, handle, proof, live=live)

        @contextmanager
        def admission():
            with registry.guard:
                if context.is_interrupted() or lease.cancel.is_set() or registry.generation != generation:
                    raise ValueError(_DENIED)
                recheck()
                for name, handle in refs.items():
                    current = authority.password(backend, handle, proofs[handle].selection)
                    if current != deliveries[name]:
                        raise ValueError(_DENIED)
                recheck()
                registry.add(lease)
                yield

        next_identity_check = 0.0

        def cancelled():
            nonlocal next_identity_check
            if lease.cancel.is_set() or context.is_interrupted():
                return True
            try:
                # Pure snapshot reads avoid mutating account/lock state in the executor callback.
                recheck(live=False)
                now = time.monotonic()
                if now >= next_identity_check:
                    authority.account_current(next(iter(proofs.values())))
                    next_identity_check = now + 0.5
                return lease.cancel.is_set()
            except (Exception, ConfigBackendUnavailable):  # health: allow BLE001 -- Privacy boundary: CLI exceptions and tracebacks can contain credentials; return fixed text only.
                lease.cancel.set()
                return True

        try:
            result = execution.execute(command, bound.workdir, deliveries, timeout,
                                       admission=admission, cancelled=cancelled)
        finally:
            lease.done.set()
        with registry.guard:
            if cancelled():
                return _denied(cancelled=True)
            recheck()
        return {**result, 'success': result['exit_code'] == 0 and not any(
            result.get(flag) for flag in ('cancelled', 'timed_out', 'output_withheld', 'error'))}
    except (Exception, ConfigBackendUnavailable):  # health: allow BLE001 -- Privacy boundary: CLI exceptions and tracebacks can contain credentials; return fixed text only.
        return _denied(cancelled=bool(lease and lease.cancel.is_set()))
    finally:
        deliveries.clear()
