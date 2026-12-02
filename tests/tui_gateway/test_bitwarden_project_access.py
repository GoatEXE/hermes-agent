"""Metadata-only Bitwarden project access through real, profile-scoped RPC handlers."""
from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path

import pytest

from agent.vault_backends.bitwarden import BitwardenLoginBackend
from hermes_cli import projects_db
from tui_gateway import server


@pytest.fixture
def vault(tmp_path, monkeypatch):
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    home.joinpath("config.yaml").write_text("vault:\n  bitwarden:\n    enabled: true\n")
    with projects_db.connect_closing() as conn:
        project = projects_db.create_project(conn, name="App")
    state = {"account": "account-a", "server": "https://vault.bitwarden.com", "calls": [],
             "items": [{"id": "item-a", "name": "API credential", "type": 2,
                        "notes": "never-persist-this-secret", "fields": [{"value": "secret-field"}]},
                       {"id": "item-b", "name": "Login without URI", "type": 1,
                        "login": {"password": "secret-password", "username": "private-user"}}]}

    def run(self, *args):
        state["calls"].append(args)
        if args == ("status",):
            return json.dumps({"status": "unlocked", "userId": state["account"],
                               "serverUrl": state["server"], "userEmail": "private@example.com"})
        if args == ("sync",):
            return "Syncing complete."
        if args == ("list", "organizations"):
            return json.dumps(state.get("organizations", [{"id": "org-a", "name": "Team", "secret": "org-secret"}]))
        if args == ("list", "collections"):
            return json.dumps(state.get("collections", [{"id": "col-a", "name": "Shared", "organizationId": "org-a"}]))
        assert args == ("list", "items")
        return json.dumps(state["items"])

    monkeypatch.setattr(BitwardenLoginBackend, "_run", run)
    monkeypatch.setattr("agent.vault_backends.base.is_installed", lambda name: name == "bitwarden")
    return home, project, state


def call(method, **params):
    return server._methods[method](1, params)


def result(method, **params):
    envelope = call(method, **params)
    assert "error" not in envelope, envelope
    return envelope["result"]


PERSONAL = {"organization_id": None, "collection_id": None, "personal": True}


def test_selected_source_filters_membership_and_scope_changes_revoke_grants(vault):
    home, project, state = vault
    state["items"] += [
        {"id": "shared", "name": "Allowed", "type": 2, "organizationId": "org-a", "collectionIds": ["col-a"]},
        {"id": "other-folder", "name": "Other", "type": 2, "organizationId": "org-a", "collectionIds": []},
        {"id": "foreign", "name": "Wrong org", "type": 2, "organizationId": "org-b", "collectionIds": ["col-a"]},
    ]
    selected = {"organization_id": "org-a", "collection_id": "col-a", "personal": False}
    snapshot = result("vault.bitwarden.sync", selection=selected)
    assert [item["id"] for item in snapshot["items"]] == ["bw:shared"]
    assert snapshot["selection"] == selected
    persisted = b"".join(p.read_bytes() for p in home.glob("projects.db*"))
    for forbidden in (b"Wrong org", b"never-persist-this-secret", b"secret-password", b"org-secret"):
        assert forbidden not in persisted
    result("vault.project_access.set", project_id=project, item_id="bw:shared", enabled=True)
    assert result("vault.bitwarden.sync") == snapshot
    assert result("vault.project_access.list", project_id=project)["item_ids"] == ["bw:shared"]
    selected["collection_id"] = None
    snapshot = result("vault.bitwarden.sync", selection=selected)
    assert {item["id"] for item in snapshot["items"]} == {"bw:shared", "bw:other-folder"}
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}
    snapshot = result("vault.bitwarden.sync", selection=PERSONAL)
    assert {item["id"] for item in snapshot["items"]} == {"bw:item-a", "bw:item-b"}
    assert result("vault.bitwarden.items") == snapshot
    snapshot = result("vault.bitwarden.sync", selection=None)
    assert snapshot["selection"] is None and snapshot["items"] == []
    assert result("vault.bitwarden.sync")["items"] == []


def test_account_change_invalidates_source_hierarchy_and_selection(vault):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    state["account"] = "account-b"
    result("vault.project_access.list", project_id=project)
    snapshot = result("vault.bitwarden.items")
    assert snapshot["organizations"] == [] and snapshot["collections"] == []
    assert snapshot["selection"] is None and snapshot["items"] == []
    assert result("vault.bitwarden.sync")["items"] == []


@pytest.mark.parametrize("selection", [
    {}, {"organization_id": None, "collection_id": None, "personal": False},
    {"organization_id": "org-a", "collection_id": None, "personal": True},
    {"organization_id": None, "collection_id": "col-a", "personal": True},
    {"organization_id": "missing", "collection_id": None, "personal": False},
    {"organization_id": "org-a", "collection_id": "missing", "personal": False},
    {"organization_id": "org-a", "collection_id": "col-b", "personal": False},
    {"organization_id": None, "collection_id": None, "personal": "true"},
    {**PERSONAL, "filter": "--search anything"},
])
def test_invalid_source_requests_do_not_widen_or_replace_selection(vault, selection):
    _, _, state = vault
    state["organizations"] = [{"id": "org-a", "name": "A"}, {"id": "org-b", "name": "B"}]
    state["collections"] = [{"id": "col-b", "name": "B folder", "organizationId": "org-b"}]
    before = result("vault.bitwarden.sync", selection=PERSONAL)
    state["calls"].clear()
    assert "error" in call("vault.bitwarden.sync", selection=selection)
    assert result("vault.bitwarden.items") == before
    assert ("list", "items") not in state["calls"]


def test_legacy_all_vault_cache_migrates_to_no_selection_and_no_grants(vault):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    with projects_db.connect_closing() as conn:
        conn.execute("DROP TABLE bitwarden_sources")
        conn.commit()
    state["calls"].clear()
    snapshot = result("vault.bitwarden.items")
    assert snapshot["items"] == [] and snapshot["selection"] is None
    assert snapshot["organizations"] == [] and snapshot["collections"] == []
    assert not state["calls"]
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


def test_removed_selected_collection_clears_items_and_grants_without_widening(vault):
    _, project, state = vault
    state["items"][0].update(organizationId="org-a", collectionIds=["col-a"])
    selected = {"organization_id": "org-a", "collection_id": "col-a", "personal": False}
    result("vault.bitwarden.sync", selection=selected)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    state["collections"] = []
    state["calls"].clear()
    snapshot = result("vault.bitwarden.sync")
    assert snapshot["selection"] is None and snapshot["items"] == []
    assert ("list", "items") not in state["calls"]
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


def test_source_change_revocation_survives_item_refresh_failure(vault, monkeypatch):
    _, project, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    run = BitwardenLoginBackend._run

    def fail_items(self, *args):
        if args == ("list", "items"):
            raise RuntimeError("raw-secret-failure")
        return run(self, *args)

    monkeypatch.setattr(BitwardenLoginBackend, "_run", fail_items)
    assert "error" in call("vault.bitwarden.sync", selection={
        "organization_id": "org-a", "collection_id": None, "personal": False})
    assert result("vault.bitwarden.items")["items"] == []
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


def test_inflight_sync_cannot_restore_items_after_source_cleared(vault, monkeypatch):
    _, _, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    run = BitwardenLoginBackend._run
    switched = False

    def clear_during_items(self, *args):
        nonlocal switched
        answer = run(self, *args)
        if args == ("list", "items") and not switched:
            switched = True
            result("vault.bitwarden.sync", selection=None)
        return answer

    monkeypatch.setattr(BitwardenLoginBackend, "_run", clear_during_items)
    assert "error" in call("vault.bitwarden.sync")
    snapshot = result("vault.bitwarden.items")
    assert snapshot["items"] == [] and snapshot["selection"] is None


def test_initial_sync_discovers_sources_without_exposing_items(vault):
    _, _, state = vault
    snapshot = result("vault.bitwarden.sync")
    assert snapshot["items"] == []
    assert snapshot["selection"] is None
    assert snapshot["organizations"] == [{"id": "org-a", "label": "Team"}]
    assert snapshot["collections"] == [{"id": "col-a", "label": "Shared", "organization_id": "org-a"}]
    assert ("list", "items") not in state["calls"]


def test_sync_projects_metadata_only_and_cached_items_never_run_cli(vault):
    home, _, state = vault
    assert result("vault.bitwarden.items") == {"items": [], "identity": None, "organizations": [], "collections": [], "selection": None}
    assert not state["calls"]
    synced = result("vault.bitwarden.sync", selection=PERSONAL)
    assert synced["items"] == [{"id": "bw:item-a", "label": "API credential", "kind": "secure_note"},
                               {"id": "bw:item-b", "label": "Login without URI", "kind": "login"}]
    assert isinstance(synced["identity"], str) and len(synced["identity"]) == 64
    state["calls"].clear()
    assert result("vault.bitwarden.items") == synced
    assert not state["calls"]
    persisted = b"".join(p.read_bytes() for p in home.glob("projects.db*"))
    for forbidden in (b"never-persist-this-secret", b"secret-field", b"secret-password", b"private-user",
                      b"private@example.com", b"account-a", b"https://vault.bitwarden.com"):
        assert forbidden not in persisted
    assert "vault.bitwarden.sync" in server._LONG_HANDLERS


def test_cached_snapshot_keeps_identity_and_items_from_one_database_version(vault, monkeypatch):
    from contextlib import contextmanager

    from agent.vault_backends import project_access
    from hermes_cli.sqlite_util import write_txn

    _, _, state = vault
    before = result("vault.bitwarden.sync", selection=PERSONAL)
    original_connection = project_access._connection
    changed = False

    @contextmanager
    def interleaved_reader():
        with original_connection() as reader:
            def rebind_between_reads(statement):
                nonlocal changed
                if changed or not statement.startswith("SELECT id, label, kind FROM bitwarden_items"):
                    return
                changed = True
                with projects_db.connect_closing() as writer, write_txn(writer):
                    writer.execute("UPDATE bitwarden_identity SET fingerprint='next-account'")
                    writer.execute("DELETE FROM bitwarden_items")
                    writer.execute("INSERT INTO bitwarden_items VALUES ('bw:new', 'Other account', 'login')")

            reader.set_trace_callback(rebind_between_reads)
            yield reader

    monkeypatch.setattr(project_access, "_connection", interleaved_reader)
    state["calls"].clear()
    assert result("vault.bitwarden.items") == before
    assert changed
    assert not state["calls"]
    assert result("vault.bitwarden.items") == {
        "identity": "next-account",
        "organizations": before["organizations"], "collections": before["collections"], "selection": PERSONAL,
        "items": [{"id": "bw:new", "label": "Other account", "kind": "login"}],
    }


def test_grants_are_default_deny_persisted_exact_project_and_known_items_only(vault):
    _, project, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}
    expected = {"item_ids": ["bw:item-a"]}
    assert result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True) == expected
    assert result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True) == expected
    assert result("vault.project_access.list", project_id=project) == expected
    with projects_db.connect_closing() as conn:
        other = projects_db.create_project(conn, name="Other")
    assert result("vault.project_access.list", project_id=other) == {"item_ids": []}
    for invalid in ("missing", "app", "../profile"):
        assert "error" in call("vault.project_access.list", project_id=invalid)
        assert "error" in call("vault.project_access.set", project_id=invalid, item_id="bw:item-a", enabled=True)
    assert "error" in call("vault.project_access.set", project_id=project, item_id="bw:missing", enabled=True)
    assert result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=False) == {"item_ids": []}
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}
    assert "vault.project_access.list" in server._LONG_HANDLERS
    assert "vault.project_access.set" in server._LONG_HANDLERS


def test_same_identity_sync_preserves_grants_but_removes_deleted_items(vault):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    result("vault.bitwarden.sync", selection=PERSONAL)
    assert result("vault.project_access.list", project_id=project) == {"item_ids": ["bw:item-a"]}
    state["items"] = [state["items"][1]]
    result("vault.bitwarden.sync", selection=PERSONAL)
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


@pytest.mark.parametrize("field,value", [("account", "account-b"), ("server", "https://vault.other.test")])
def test_observed_identity_change_revokes_even_when_sync_fails(vault, monkeypatch, field, value):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    old = state[field]
    state[field] = value
    run = BitwardenLoginBackend._run

    def fail_refresh(self, *args):
        if args == ("sync",):
            raise RuntimeError("secret-raw-error private@example.com")
        return run(self, *args)

    monkeypatch.setattr(BitwardenLoginBackend, "_run", fail_refresh)
    error = call("vault.bitwarden.sync")
    assert "error" in error and "secret-raw-error" not in json.dumps(error)
    assert result("vault.bitwarden.items")["items"] == []
    state[field] = old
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


def test_identity_change_during_sync_revokes_and_never_caches_mixed_snapshot(vault, monkeypatch):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    run = BitwardenLoginBackend._run

    def switch_account(self, *args):
        answer = run(self, *args)
        if args == ("list", "items"):
            state["account"] = "account-b"
        return answer

    monkeypatch.setattr(BitwardenLoginBackend, "_run", switch_account)
    assert "error" in call("vault.bitwarden.sync")
    assert result("vault.bitwarden.items")["items"] == []
    state["account"] = "account-a"
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


@pytest.mark.parametrize("enabled", ["false", "true", 0, 1, None, [], {}])
def test_grant_toggle_rejects_non_boolean_inputs(vault, enabled):
    _, project, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    assert "error" in call("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=enabled)
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


@pytest.mark.parametrize("operation", ["list", "set"])
@pytest.mark.parametrize("field,value", [("account", "account-b"), ("server", "https://vault.other.test")])
def test_grant_operations_invalidate_changed_identity_before_answering(vault, operation, field, value):
    _, project, state = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    state[field] = value
    if operation == "list":
        assert result("vault.project_access.list", project_id=project) == {"item_ids": []}
    else:
        assert "error" in call("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    assert result("vault.bitwarden.items")["items"] == []
    result("vault.bitwarden.sync", selection=PERSONAL)
    assert result("vault.project_access.list", project_id=project) == {"item_ids": []}


@pytest.mark.parametrize("status", [{"status": "locked"}, {"status": "unauthenticated"},
                                   {"status": "unlocked", "userId": "account-a"}, [], "secret-invalid-json"])
def test_unverifiable_identity_fails_closed_without_raw_errors(vault, monkeypatch, status, caplog):
    _, project, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    monkeypatch.setattr(BitwardenLoginBackend, "_run", lambda *args: json.dumps(status))
    for method, params in [("vault.bitwarden.sync", {}),
                           ("vault.project_access.list", {"project_id": project}),
                           ("vault.project_access.set", {"project_id": project, "item_id": "bw:item-a", "enabled": True})]:
        error = call(method, **params)
        assert "error" in error
        assert "secret-invalid-json" not in json.dumps(error)
    assert "secret-invalid-json" not in caplog.text


def test_deleted_project_grants_cascade_and_disabled_backend_is_denied(vault):
    home, project, _ = vault
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True)
    home.joinpath("config.yaml").write_text("vault:\n  bitwarden:\n    enabled: false\n")
    assert "error" in call("vault.project_access.list", project_id=project)
    assert "error" in call("vault.bitwarden.sync")
    with projects_db.connect_closing() as conn:
        projects_db.delete_project(conn, project)
        assert not conn.execute("SELECT 1 FROM bitwarden_project_grants").fetchone()
    assert "error" in call("vault.project_access.list", project_id=project)


class Wire:
    def __init__(self):
        self.event = threading.Event()
        self.response = None

    def write(self, response):
        self.response = response
        self.event.set()
        return True


def wire_result(method, **params):
    wire = Wire()
    response = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, wire)
    if response is None:
        assert wire.event.wait(10), "RPC worker did not answer"
        response = wire.response
    assert response is not None and "result" in response, response
    return response["result"]


@pytest.mark.platforms("posix")
def test_real_cli_rpc_unlock_and_project_cache_are_profile_scoped(tmp_path, monkeypatch):
    from agent import secret_scope
    from hermes_constants import get_hermes_home

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    launch = tmp_path / "launch"
    launch.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(launch))
    homes = {}
    for name in ("alpha", "beta"):
        home = tmp_path / name
        home.mkdir()
        homes[name] = home
        binary = home / "fixture-bw"
        binary.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
name = Path(__file__).parent.name
command = sys.argv[1:]
if command[0] == "unlock":
    assert os.environ["HERMES_BW_MASTER"] == "fixture-master"
    print("fixture-token-" + name)
else:
    assert os.environ["BW_SESSION"] == "fixture-token-" + name
    if command[0] == "status":
        print(json.dumps({"status": "unlocked", "serverUrl": "https://fixture.invalid", "userId": name}))
    elif command[:2] in (["list", "organizations"], ["list", "collections"]):
        print("[]")
    elif command[:2] == ["list", "items"]:
        print(json.dumps([{"id": "same-id", "name": name, "type": 2, "notes": "fixture-secret"}]))
    else:
        assert command[0] == "sync"
        print("complete")
''')
        binary.chmod(0o700)
        home.joinpath("config.yaml").write_text(json.dumps({"vault": {"bitwarden": {"binary_path": str(binary)}}}))
        with projects_db.connect_closing(home / "projects.db") as conn:
            # Same project ID in two profiles must still be two distinct grant sets.
            conn.execute("INSERT INTO projects(id, slug, name, created_at) VALUES ('same-project', 'app', 'App', 0)")
            conn.commit()
    monkeypatch.setattr(server, "_profile_home", lambda name: homes[name])
    previous = secret_scope.is_multiplex_active()
    secret_scope.set_multiplex_active(True)
    ambient = dict(os.environ)
    try:
        snapshots = {}
        for profile in homes:
            assert wire_result("vault.bitwarden.items", profile=profile) == {"items": [], "identity": None, "organizations": [], "collections": [], "selection": None}
            wire_result("vault.unlock", profile=profile, name="bitwarden", password="fixture-master")
            snapshots[profile] = wire_result("vault.bitwarden.sync", profile=profile, selection=PERSONAL)
            assert snapshots[profile]["items"][0]["label"] == profile
        assert snapshots["alpha"]["identity"] != snapshots["beta"]["identity"]
        wire_result("vault.project_access.set", profile="alpha", project_id="same-project", item_id="bw:same-id", enabled=True)
        assert wire_result("vault.project_access.list", profile="beta", project_id="same-project") == {"item_ids": []}
        assert wire_result("vault.project_access.list", profile="alpha", project_id="same-project") == {"item_ids": ["bw:same-id"]}
        assert "error" in call("vault.project_access.list", profile="beta", project_id="missing")
        for profile in homes:
            assert wire_result("vault.bitwarden.items", profile=profile) == snapshots[profile]
            wire_result("vault.lock", profile=profile, name="bitwarden")
            assert "error" in call("vault.project_access.list", profile=profile, project_id="same-project")
        assert get_hermes_home() == launch
        assert dict(os.environ) == ambient
        assert not launch.joinpath("projects.db").exists()
    finally:
        secret_scope.set_multiplex_active(previous)