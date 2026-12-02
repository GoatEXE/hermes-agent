"""Fixed local password-use diagnostic, not a remote credential validator or signer."""
from __future__ import annotations

import hmac
import re
import secrets

from agent.vault_backends.project_access import _backend
from agent.vault_backends.project_commands.authority import check, password, snapshot


def local_auth_probe(project_id: str, item_id: str) -> dict:
    """Retrieve and internally use a granted password; expose no derived secret material."""
    if re.fullmatch(r"bw:[A-Za-z0-9][A-Za-z0-9_-]*", item_id) is None:
        raise ValueError("Diagnostic denied")
    authority = snapshot(project_id, item_id)
    check(project_id, item_id, authority)
    backend = _backend()
    value = password(backend, item_id, authority.selection)
    try:
        check(project_id, item_id, authority)
        challenge = secrets.token_bytes(32)
        key = value.encode("utf-8")
        try:
            check(project_id, item_id, authority)
            success = hmac.compare_digest(hmac.digest(key, challenge, "sha256"),
                                          hmac.digest(key, challenge, "sha256"))
            check(project_id, item_id, authority)
        finally:
            del key
        return {"success": success, "operation": "local_auth_probe"}
    finally:
        del value
