"""Bitwarden Password Manager logins as a vault backend (``bw`` CLI).

This is the personal/org *password* vault (``bw``), distinct from the
Bitwarden Secrets Manager (``bws``) source that hydrates API keys at startup.
Unlock: ``bw unlock --raw --passwordenv VAR`` (the CLI rejects a piped password) mints a
``BW_SESSION`` token. List: ``bw list items`` filtered to type=1 (login) with
a URI. Resolve: ``bw get password <id>``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from agent.secret_sources.base import run_cli, scrub_ansi
from agent.vault_backends import unlock as _unlock
from agent.vault_backends.base import LoginBackend, UnlockRequired, run_with_secret_env
from agent.vault_backends.bitwarden_cli import find_bw
from agent.vault_store import VaultItemMeta, normalize_origin

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
_ENV_KEEP = ("PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SystemRoot",
             "TMPDIR", "TMP", "TEMP", "XDG_CONFIG_HOME", "BITWARDENCLI_APPDATA_DIR")


class BitwardenLoginBackend(LoginBackend):
    name = "bitwarden"
    display_name = "Bitwarden"
    prefix = "bw:"
    needs_unlock = True

    def __init__(self, cfg: Optional[dict] = None):
        self.cfg = cfg or {}

    def _bw(self) -> Path:
        from hermes_cli.profiles_run_elsewhere import run_elsewhere_refusal
        if (refused := run_elsewhere_refusal()) is not None:  # that backend writes the binary_path named here
            raise RuntimeError(refused)
        explicit = str(self.cfg.get("binary_path") or "")
        found = find_bw(explicit)
        if found is None:
            raise RuntimeError("Bitwarden CLI (bw) not found — install it or set vault.bitwarden.binary_path")
        return found

    def _env(self, session_token: Optional[str]) -> dict[str, str]:
        env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
        env["NO_COLOR"] = "1"
        if session_token:
            env["BW_SESSION"] = session_token
        return env

    def is_unlocked(self) -> bool:
        return _unlock.is_unlocked(self.name)

    def unlock(self, master_password: str) -> None:
        # bw refuses a piped password ("Master password is required"); its non-interactive contract is
        # --passwordenv: the variable exists only in the child's environment, never in argv or ours.
        generation = _unlock.begin_unlock(self.name)
        proc = run_with_secret_env([str(self._bw()), "unlock", "--raw", "--nointeraction", "--passwordenv", "HERMES_BW_MASTER"],
                                   env=self._env(None), secret_env="HERMES_BW_MASTER", secret=master_password,
                                   timeout=_TIMEOUT, label="bw")
        token = (proc.stdout or "").strip()
        if proc.returncode != 0 or not token:
            err = scrub_ansi(proc.stderr or "").strip()[:200]
            if "not logged in" in err.lower():
                err = "not logged in — run `bw login` once in a terminal first"
            raise RuntimeError(f"Bitwarden unlock failed: {err or 'no session key'}")
        if not _unlock.store_session_token(self.name, token, generation):
            raise RuntimeError("Bitwarden was locked while unlocking; try again")

    def _run(self, *args: str) -> str:
        token = _unlock.get_session_token(self.name)
        if not token:
            raise UnlockRequired(self)
        proc = run_cli([str(self._bw()), *args, "--nointeraction"], env=self._env(token), timeout=_TIMEOUT,
                       label="bw", timeout_message="bw timed out", stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            err = scrub_ansi(proc.stderr or "")
            if "locked" in err.lower() or "session" in err.lower():
                _unlock.lock(self.name)
                raise UnlockRequired(self)
            raise RuntimeError(f"bw failed: {err[:200]}")
        return proc.stdout or ""

    def project_identity(self) -> str:
        """Account/server fingerprint, never the raw account identifier or email."""
        status = json.loads(self._run("status"))
        if (not isinstance(status, dict) or status.get("status") != "unlocked"
                or not isinstance(status.get("userId"), str) or not status["userId"]
                or not isinstance(status.get("serverUrl"), str) or not status["serverUrl"]):
            raise RuntimeError("Bitwarden identity unavailable; unlock and sync again")
        identity = json.dumps([status["serverUrl"], status["userId"]], separators=(",", ":"))
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()

    def sync_project_sources(self) -> dict:
        """Discover organization/collection labels through fixed CLI commands only."""
        self._run("sync")
        organizations = self._project_rows("organizations")
        collections = self._project_rows("collections")
        orgs = [{"id": row["id"], "label": row["name"]} for row in organizations]
        known = {row["id"] for row in orgs}
        cols = [{"id": row["id"], "label": row["name"], "organization_id": row["organizationId"]}
                for row in collections if row.get("organizationId") in known]
        return {"organizations": orgs, "collections": cols}

    def _project_rows(self, resource: str) -> list[dict]:
        raw = json.loads(self._run("list", resource))
        if not isinstance(raw, list) or any(
                not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]
                or not isinstance(row.get("name"), str) for row in raw):
            raise RuntimeError("Invalid Bitwarden metadata list")
        return raw

    def sync_project_items(self, selection: dict) -> list[dict[str, str]]:
        """Project only selected-source metadata; never rely on CLI filter combinations."""
        raw = json.loads(self._run("list", "items"))
        if not isinstance(raw, list):
            raise RuntimeError("Invalid Bitwarden item list")
        kinds = {1: "login", 2: "secure_note", 3: "card", 4: "identity", 5: "ssh_key"}
        items = []
        for item in raw:
            if not isinstance(item, dict):
                raise RuntimeError("Invalid Bitwarden item")
            organization = item.get("organizationId")
            if selection["personal"]:
                if organization is not None:
                    continue
            elif organization != selection["organization_id"]:
                continue
            collection = selection["collection_id"]
            memberships = item.get("collectionIds")
            if collection is not None and (not isinstance(memberships, list) or collection not in memberships):
                continue
            item_id, label, kind = item.get("id"), item.get("name"), kinds.get(item.get("type"))
            if item.get("deletedDate") or kind is None:
                continue
            if not isinstance(item_id, str) or not item_id or not isinstance(label, str):
                raise RuntimeError("Invalid Bitwarden item metadata")
            items.append({"id": f"{self.prefix}{item_id}", "label": label, "kind": kind})
        return items

    def list_items(self) -> list[VaultItemMeta]:
        if not self.is_unlocked():
            return []
        raw = json.loads(self._run("list", "items") or "[]")
        out: list[VaultItemMeta] = []
        for item in raw if isinstance(raw, list) else []:
            if item.get("type") != 1 or not isinstance(item.get("login"), dict):
                continue
            login = item["login"]
            origins: list[str] = []
            for uri in login.get("uris") or []:
                if uri.get("match") == 5:  # Bitwarden URI match "Never": not a fill target
                    continue
                try:
                    origin = normalize_origin(str(uri.get("uri") or ""))
                except Exception:
                    continue
                if origin and origin not in origins:
                    origins.append(origin)
            if not origins:
                continue
            username = str(login.get("username") or "").strip() or None
            # Fill targets are browser pages, so app URIs (androidapp:// etc.) never widen
            # the fill set; an app-URI-only item keeps its single origin exactly as before.
            web_origins = tuple(o for o in origins if o.startswith(("http://", "https://"))) or (origins[0],)
            out.append(VaultItemMeta(
                id=f"{self.prefix}{item.get('id')}", kind="login", label=str(item.get("name") or origins[0]),
                origin=origins[0], created_at=str(item.get("creationDate") or ""),
                identifier_type="username" if username else None, identifier=username,
                allowed_origins=web_origins))
        return out

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        return next((m for m in self.list_items() if m.id == handle), None)

    def resolve_password(self, handle: str) -> str:
        return self._run("get", "password", handle[len(self.prefix):]).rstrip("\r\n")

    def resolve_otp(self, handle: str) -> Optional[str]:
        # `bw get totp <id>` mints the current code from the item's TOTP seed; "No TOTP available" otherwise.
        try:
            code = self._run("get", "totp", handle[len(self.prefix):]).strip()
        except Exception:
            return None
        return code if code.isdigit() else None
