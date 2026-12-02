"""Profile-local projected Bitwarden metadata and explicit project grants.

The projects DB owns lifetime and transactions. Only allowlisted metadata enters it;
raw CLI output remains transient inside BitwardenLoginBackend. The separate
project_probe module consumes grants only for the fixed local diagnostic.
"""
from __future__ import annotations

import json
from contextlib import contextmanager

from agent.vault_backends.base import enabled_backends
from agent.vault_backends.bitwarden import BitwardenLoginBackend
from hermes_cli import projects_db
from hermes_cli.sqlite_util import write_txn
from agent.vault_backends.project_commands.leases import for_home, profile_mutation


_SCHEMA = """
CREATE TABLE IF NOT EXISTS bitwarden_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    fingerprint TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bitwarden_items (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    kind TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bitwarden_project_grants (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    item_id TEXT NOT NULL REFERENCES bitwarden_items(id) ON DELETE CASCADE,
    PRIMARY KEY (project_id, item_id)
);
CREATE TABLE IF NOT EXISTS bitwarden_sources (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    organizations TEXT NOT NULL,
    collections TEXT NOT NULL,
    selection TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bitwarden_authority_revision (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO bitwarden_authority_revision VALUES (1, 0);
CREATE TRIGGER IF NOT EXISTS bitwarden_grant_added AFTER INSERT ON bitwarden_project_grants
BEGIN UPDATE bitwarden_authority_revision SET revision=revision+1; END;
CREATE TRIGGER IF NOT EXISTS bitwarden_grant_removed AFTER DELETE ON bitwarden_project_grants
BEGIN UPDATE bitwarden_authority_revision SET revision=revision+1; END;
CREATE TRIGGER IF NOT EXISTS bitwarden_project_archived AFTER UPDATE OF archived ON projects
WHEN OLD.archived != NEW.archived
BEGIN UPDATE bitwarden_authority_revision SET revision=revision+1; END;
"""


def _backend() -> BitwardenLoginBackend:
    backend = next((b for b in enabled_backends() if isinstance(b, BitwardenLoginBackend)), None)
    if backend is None:
        raise RuntimeError("Bitwarden is not enabled or installed")
    return backend


@contextmanager
def _connection():
    with projects_db.connect_closing() as conn:
        conn.executescript(_SCHEMA)
        with write_txn(conn):
            if not conn.execute("SELECT 1 FROM bitwarden_sources").fetchone():
                conn.execute("DELETE FROM bitwarden_items")
                conn.execute("INSERT INTO bitwarden_sources VALUES (1, '[]', '[]', 'null', 0)")
        yield conn


def _snapshot(conn) -> dict:
    identity = conn.execute("SELECT fingerprint FROM bitwarden_identity WHERE singleton=1").fetchone()
    source = conn.execute("SELECT organizations, collections, selection FROM bitwarden_sources").fetchone()
    return {"items": [dict(row) for row in conn.execute("SELECT id, label, kind FROM bitwarden_items ORDER BY id")],
            "identity": identity[0] if identity else None,
            "organizations": json.loads(source[0]), "collections": json.loads(source[1]),
            "selection": json.loads(source[2])}


def cached_items() -> dict:
    """Render-only read: never discovers a backend, checks status or invokes a CLI."""
    with _connection() as conn:
        # Identity, source hierarchy/selection and items must share one WAL snapshot.
        conn.execute("BEGIN")
        return _snapshot(conn)


@profile_mutation
def sync_items(selection: dict | None = None, *, selection_supplied: bool = False) -> dict:
    backend = _backend()
    identity = _observe_identity(backend)
    with _connection() as conn:
        conn.execute("BEGIN")
        previous = _snapshot(conn)["selection"]
        revision = conn.execute("SELECT revision FROM bitwarden_sources").fetchone()[0]
    sources = backend.sync_project_sources()
    chosen = selection if selection_supplied else previous
    if chosen is not None:
        valid = _known_selection(chosen, sources)
        if not valid and selection_supplied:
            raise ValueError("Unknown Bitwarden source")
        if not valid:
            chosen = None
    if _observe_identity(backend) != identity:
        raise RuntimeError("Bitwarden identity changed during sync")
    with _connection() as conn, write_txn(conn):
        _require_identity(conn, identity)
        _require_revision(conn, revision)
        if chosen != previous:
            conn.execute("DELETE FROM bitwarden_items")
        conn.execute("UPDATE bitwarden_sources SET organizations=?, collections=?, selection=?, revision=revision+1",
                     (json.dumps(sources["organizations"]), json.dumps(sources["collections"]), json.dumps(chosen)))
    items = backend.sync_project_items(chosen) if chosen is not None else []
    if _observe_identity(backend) != identity:
        raise RuntimeError("Bitwarden identity changed during sync")
    with _connection() as conn, write_txn(conn):
        _require_identity(conn, identity)
        _require_revision(conn, revision + 1)
        current_ids = {item["id"] for item in items}
        stale = [(row[0],) for row in conn.execute("SELECT id FROM bitwarden_items") if row[0] not in current_ids]
        conn.executemany("DELETE FROM bitwarden_items WHERE id=?", stale)
        conn.executemany(
            "INSERT INTO bitwarden_items(id, label, kind) VALUES (:id, :label, :kind) "
            "ON CONFLICT(id) DO UPDATE SET label=excluded.label, kind=excluded.kind", items)
        return _snapshot(conn)


def _known_selection(selection: dict, sources: dict) -> bool:
    organization, collection = selection["organization_id"], selection["collection_id"]
    if selection["personal"]:
        return organization is None and collection is None
    if not organization or organization not in {row["id"] for row in sources["organizations"]}:
        return False
    return collection is None or any(row["id"] == collection and row["organization_id"] == organization
                                     for row in sources["collections"])


def _require_revision(conn, revision: int) -> None:
    if conn.execute("SELECT revision FROM bitwarden_sources").fetchone()[0] != revision:
        raise ValueError("Bitwarden source changed; sync again")


def _require_project(conn, project_id: str) -> None:
    # Unlike the human-facing projects API, grants never accept a mutable slug as identity.
    if not conn.execute("SELECT 1 FROM projects WHERE id=?", (project_id,)).fetchone():
        raise ValueError("Project not found")


def _verify_identity(conn, identity: str) -> None:
    row = conn.execute("SELECT fingerprint FROM bitwarden_identity WHERE singleton=1").fetchone()
    if row is None or row[0] != identity:
        conn.execute("DELETE FROM bitwarden_items")  # FK cascades revoke every previous grant.
        conn.execute("UPDATE bitwarden_sources SET organizations='[]', collections='[]', selection='null', revision=revision+1")
        conn.execute("INSERT OR REPLACE INTO bitwarden_identity VALUES (1, ?)", (identity,))


def _require_identity(conn, identity: str) -> None:
    row = conn.execute("SELECT fingerprint FROM bitwarden_identity WHERE singleton=1").fetchone()
    if row is None or row[0] != identity:
        raise ValueError("Bitwarden identity changed; sync again")


def _observe_identity(backend: BitwardenLoginBackend) -> str:
    identity = backend.project_identity()
    registry = for_home()
    with registry.guard:
        with _connection() as conn:
            previous = conn.execute("SELECT fingerprint FROM bitwarden_identity WHERE singleton=1").fetchone()
        if previous is None or previous[0] != identity:
            with registry.revoking():
                with _connection() as conn, write_txn(conn):
                    _verify_identity(conn, identity)
    return identity


def _grant_snapshot(conn, project_id: str) -> dict:
    return {"item_ids": [row[0] for row in conn.execute(
        "SELECT item_id FROM bitwarden_project_grants WHERE project_id=? ORDER BY item_id", (project_id,))]}


def list_access(project_id: str) -> dict:
    _observe_identity(_backend())
    with _connection() as conn:
        _require_project(conn, project_id)
        return _grant_snapshot(conn, project_id)


@profile_mutation
def set_access(project_id: str, item_id: str, enabled: bool) -> dict:
    with _connection() as conn:
        _require_project(conn, project_id)
        identity = _backend().project_identity()
        # Commit revocation even if the subsequent request refers to an old account's item.
        with write_txn(conn):
            _verify_identity(conn, identity)
        with write_txn(conn):
            _require_project(conn, project_id)
            _require_identity(conn, identity)
            if enabled:
                if not conn.execute("SELECT 1 FROM bitwarden_items WHERE id=?", (item_id,)).fetchone():
                    raise ValueError("Sync Bitwarden before granting this item")
                conn.execute("INSERT OR IGNORE INTO bitwarden_project_grants VALUES (?, ?)", (project_id, item_id))
            else:
                conn.execute("DELETE FROM bitwarden_project_grants WHERE project_id=? AND item_id=?", (project_id, item_id))
            return _grant_snapshot(conn, project_id)
