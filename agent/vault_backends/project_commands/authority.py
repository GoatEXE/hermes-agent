"""Shared Bitwarden project authority and live login membership validation."""
from __future__ import annotations

import json
import hashlib
import subprocess
import re
from dataclasses import dataclass

from agent.vault_backends import unlock
from agent.secret_sources.base import run_cli
from agent.vault_backends.project_access import _backend, _connection


@dataclass(frozen=True)
class Authority:
    identity: str
    revision: int
    selection: str
    generation: int
    grant_revision: int


def snapshot(project_id: str, item_id: str) -> Authority:
    if not isinstance(item_id, str) or re.fullmatch(r"bw:[A-Za-z0-9][A-Za-z0-9_-]*", item_id) is None:
        raise ValueError("Secret command denied")
    with _connection() as conn:
        conn.execute("BEGIN")
        row = conn.execute(
            "SELECT i.fingerprint, s.revision, s.selection, a.revision FROM bitwarden_project_grants g "
            "JOIN projects p ON p.id=g.project_id JOIN bitwarden_items b ON b.id=g.item_id "
            "CROSS JOIN bitwarden_identity i CROSS JOIN bitwarden_sources s CROSS JOIN bitwarden_authority_revision a "
            "WHERE g.project_id=? AND g.item_id=? AND p.archived=0 AND b.kind='login'",
            (project_id, item_id)).fetchone()
        if row is None or row[2] == "null":
            raise ValueError("Secret command denied")
        return Authority(row[0], row[1], row[2], unlock.begin_unlock("bitwarden"), row[3])


def check(project_id: str, item_id: str, authority: Authority, *, live: bool = True) -> None:
    backend = _backend()
    if not backend.is_unlocked() or snapshot(project_id, item_id) != authority:
        raise ValueError("Secret command denied")
    if live and backend.project_identity() != authority.identity:
        raise ValueError("Secret command denied")
    if snapshot(project_id, item_id) != authority:
        raise ValueError("Secret command denied")


def account_current(expected: Authority) -> None:
    """Non-mutating poll: `_run` can call Lock on errors, deadlocking cleanup.

    Polling must neither refresh the unlock TTL nor acquire the admission guard.
    Only a fixed status command runs, with a short bound and no surfaced output.
    """
    backend = _backend()
    token = unlock.get_session_token('bitwarden', touch=False)
    if token is None:
        raise ValueError('Secret command denied')
    result = run_cli([str(backend._bw()), 'status', '--nointeraction'], env=backend._env(token), timeout=1,
                     label='bw', timeout_message='Status unavailable', stdin=subprocess.DEVNULL)
    status = json.loads(result.stdout or '')
    if (result.returncode or not isinstance(status, dict) or status.get('status') != 'unlocked'
            or not isinstance(status.get('userId'), str) or not status['userId']
            or not isinstance(status.get('serverUrl'), str) or not status['serverUrl']):
        raise ValueError('Secret command denied')
    encoded = json.dumps([status['serverUrl'], status['userId']], separators=(',', ':')).encode('utf-8')
    if hashlib.sha256(encoded).hexdigest() != expected.identity:
        raise ValueError('Secret command denied')


def password(backend, item_id: str, selection: str) -> str:
    item = json.loads(backend._run("get", "item", item_id[3:]))
    source = json.loads(selection)
    if (not isinstance(item, dict) or item.get("id") != item_id[3:]
            or type(item.get("type")) is not int or item["type"] != 1 or item.get("deletedDate")):
        raise ValueError("Secret command denied")
    organization = item.get("organizationId")
    permitted = organization is None if source["personal"] else organization == source["organization_id"]
    collection = source["collection_id"]
    if collection is not None:
        memberships = item.get("collectionIds")
        permitted = permitted and isinstance(memberships, list) and collection in memberships
    login = item.get("login")
    value = login.get("password") if isinstance(login, dict) else None
    if not permitted or not isinstance(value, str) or not value or "\0" in value:
        raise ValueError("Secret command denied")
    return value
