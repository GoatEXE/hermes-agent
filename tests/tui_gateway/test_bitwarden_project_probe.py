"""Local diagnostic uses only fixture passwords, never a real vault or remote service."""
from __future__ import annotations

import hmac
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from agent import secret_scope
from agent.vault_backends import unlock
from agent.vault_backends.bitwarden import BitwardenLoginBackend
from hermes_cli import projects_db
from hermes_constants import get_hermes_home
from tests.tui_gateway import test_bitwarden_project_access as access_fixtures
from tui_gateway import server

vault = access_fixtures.vault
PERSONAL = access_fixtures.PERSONAL
call = access_fixtures.call
result = access_fixtures.result
Wire = access_fixtures.Wire
wire_result = access_fixtures.wire_result


@pytest.fixture
def granted(vault, monkeypatch):
    home, project, state = vault
    unlock.store_session_token("bitwarden", "fixture-session")
    original = BitwardenLoginBackend._run

    def run(self, *args):
        if args[:2] == ("get", "item"):
            state["calls"].append(args)
            return json.dumps(next(item for item in state["items"] if item["id"] == args[2]))
        return original(self, *args)

    monkeypatch.setattr(BitwardenLoginBackend, "_run", run)
    result("vault.bitwarden.sync", selection=PERSONAL)
    result("vault.project_access.set", project_id=project, item_id="bw:item-b", enabled=True)
    state["calls"].clear()
    yield home, project, state
    unlock.lock()


def probe(project, item="bw:item-b", **extra):
    return call("vault.project_access.test", project_id=project, item_id=item, **extra)


def test_probe_consumes_password_in_random_challenge_and_returns_only_boolean(granted, monkeypatch, caplog):
    home, project, state = granted
    keys, challenges = [], []
    original = hmac.digest

    def digest(key, message, algorithm):
        keys.append(key)
        challenges.append(message)
        return original(key, message, algorithm)

    monkeypatch.setattr(hmac, "digest", digest)
    assert probe(project)["result"] == {"success": True, "operation": "local_auth_probe"}
    assert probe(project)["result"] == {"success": True, "operation": "local_auth_probe"}
    assert keys == [b"secret-password"] * 4
    assert challenges[0] == challenges[1] and challenges[2] == challenges[3]
    assert challenges[0] != challenges[2]
    assert ("get", "item", "item-b") in state["calls"]
    assert "vault.project_access.test" in server._LONG_HANDLERS
    persisted = b"".join(p.read_bytes() for p in home.glob("projects.db*"))
    assert b"secret-password" not in persisted
    assert "secret-password" not in caplog.text


def _revoke(project, *, regrant=False):
    result("vault.project_access.set", project_id=project, item_id="bw:item-b", enabled=False)
    if regrant:
        result("vault.project_access.set", project_id=project, item_id="bw:item-b", enabled=True)


def _archive(project, *, restore=False):
    with projects_db.connect_closing() as conn:
        projects_db.archive_project(conn, project)
        if restore:
            projects_db.restore_project(conn, project)


def _reunlock():
    unlock.lock()
    unlock.store_session_token("bitwarden", "fixture-new-session")


def _change_authority(change, home, project, state):
    actions = {
        "ungranted": lambda: _revoke(project),
        "revoke": lambda: _revoke(project),
        "regrant": lambda: _revoke(project, regrant=True),
        "archived": lambda: _archive(project),
        "archive": lambda: _archive(project),
        "unarchive": lambda: _archive(project, restore=True),
        "locked": unlock.lock,
        "lock": unlock.lock,
        "reunlock": _reunlock,
        "disabled": lambda: home.joinpath("config.yaml").write_text("vault:\n  bitwarden:\n    enabled: false\n"),
        "disable": lambda: home.joinpath("config.yaml").write_text("vault:\n  bitwarden:\n    enabled: false\n"),
        "account": lambda: state.update(account="other"),
        "source": lambda: result("vault.bitwarden.sync", selection=None),
        "resync": lambda: result("vault.bitwarden.sync", selection=PERSONAL),
        "kind": lambda: result("vault.project_access.set", project_id=project, item_id="bw:item-a", enabled=True),
    }
    actions[change]()


@pytest.mark.parametrize("denial", ["ungranted", "archived", "missing_project", "locked", "disabled", "account", "source", "kind"])
def test_probe_requires_current_authority_before_any_secret_fetch(granted, denial):
    home, project, state = granted
    if denial == "missing_project":
        project = "missing"
    else:
        _change_authority(denial, home, project, state)
    state["calls"].clear()
    answer = probe(project, "bw:item-a" if denial == "kind" else "bw:item-b")
    assert answer["error"]["code"] == 5095
    assert not any(args[:2] == ("get", "item") for args in state["calls"])


@pytest.mark.parametrize("item", ["", "item-b", "bw:", "bw:--help", "bw:-x", "bw:../item-b", "bw:item b", "bw:item/b", "bw:item\\b", "bw:item\nb", "op:item-b"])
def test_malformed_handles_are_rejected_before_any_cli_use(granted, item):
    _, project, state = granted
    state["calls"].clear()
    assert probe(project, item)["error"]["code"] == 5095
    assert state["calls"] == []


@pytest.mark.parametrize("change", ["organization", "collection", "deleted", "kind", "id", "missing_password", "empty_password", "nonstring_password"])
def test_probe_revalidates_full_live_item_before_consuming(granted, monkeypatch, change):
    _, project, state = granted
    item = state["items"][1]
    item.update(organizationId="org-a", collectionIds=["col-a"])
    result("vault.bitwarden.sync", selection={"organization_id": "org-a", "collection_id": "col-a", "personal": False})
    result("vault.project_access.set", project_id=project, item_id="bw:item-b", enabled=True)
    updates = {"organization": {"organizationId": "other"}, "collection": {"collectionIds": []},
               "deleted": {"deletedDate": "today"}, "kind": {"type": 2},
               "missing_password": {"login": {}}, "empty_password": {"login": {"password": ""}},
               "nonstring_password": {"login": {"password": 123}}}
    if change == "id":
        original = BitwardenLoginBackend._run
        def wrong_item(self, *args):
            answer = original(self, *args)
            if args[:2] == ("get", "item"):
                return json.dumps({**json.loads(answer), "id": "other"})
            return answer
        monkeypatch.setattr(BitwardenLoginBackend, "_run", wrong_item)
    else:
        item.update(updates[change])
    used = []
    monkeypatch.setattr(hmac, "digest", lambda *args: used.append(True) or b"proof")
    assert probe(project)["error"]["code"] == 5095
    assert used == []


def test_personal_probe_does_not_accept_item_moved_to_organization(granted, monkeypatch):
    _, project, state = granted
    state["items"][1]["organizationId"] = "org-a"
    assert probe(project)["error"]["code"] == 5095


@pytest.mark.parametrize("stage", ["fetch", "challenge", "consume"])
@pytest.mark.parametrize("change", ["revoke", "regrant", "lock", "reunlock", "source", "resync", "account", "archive", "unarchive", "disable"])
def test_authority_changes_during_probe_deny_result(granted, monkeypatch, stage, change):
    home, project, state = granted
    changed = False

    def mutate():
        nonlocal changed
        if changed:
            return
        changed = True
        _change_authority(change, home, project, state)

    if stage == "fetch":
        original = BitwardenLoginBackend._run
        def during_fetch(self, *args):
            answer = original(self, *args)
            if args[:2] == ("get", "item"):
                mutate()
            return answer
        monkeypatch.setattr(BitwardenLoginBackend, "_run", during_fetch)
    elif stage == "challenge":
        original = secrets.token_bytes
        def during_challenge(size):
            mutate()
            return original(size)
        monkeypatch.setattr(secrets, "token_bytes", during_challenge)
    used = []
    digest = hmac.digest
    def during_consume(*args):
        used.append(True)
        if stage == "consume":
            mutate()
        return digest(*args)
    monkeypatch.setattr(hmac, "digest", during_consume)
    assert probe(project)["error"]["code"] == 5095
    assert changed
    if stage != "consume":
        assert used == []


@pytest.mark.parametrize("failure", ["json", "process", "timeout", "consume"])
def test_failures_return_one_fixed_error_without_secret_logs(granted, monkeypatch, caplog, capsys, failure):
    _, project, _ = granted
    canary = "fixture-private-exception-canary"
    original = BitwardenLoginBackend._run
    def fail(self, *args):
        if args[:2] != ("get", "item"):
            return original(self, *args)
        if failure == "json":
            return canary
        if failure == "timeout":
            raise subprocess.TimeoutExpired("bw", 30, output=canary, stderr=canary)
        raise RuntimeError(canary)
    def fail_consume(*args):
        raise RuntimeError(canary)
    if failure == "consume":
        monkeypatch.setattr(hmac, "digest", fail_consume)
    else:
        monkeypatch.setattr(BitwardenLoginBackend, "_run", fail)
    answer = probe(project)
    assert answer["error"] == {"code": 5095, "message": "Local authentication diagnostic denied; check project access, source, and unlock state"}
    captured = capsys.readouterr()
    assert canary not in json.dumps(answer) + caplog.text + captured.out + captured.err


def test_probe_rejects_unknown_fields_without_cli_or_execution(granted):
    _, project, state = granted
    state["calls"].clear()
    answer = probe(project, command="ignored", url="https://never.invalid", callback="ignored")
    assert answer["error"]["code"] == 5095
    assert state["calls"] == []
    transport = Wire()
    wire = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "vault.project_access.test",
                            "params": {"project_id": project, "item_id": "bw:item-b", "command": "ignored"}}, transport)
    if wire is None:
        assert transport.event.wait(10)
        wire = transport.response
    assert wire["error"]["code"] == 4000
    assert state["calls"] == []


@pytest.mark.platforms("posix")
def test_real_fixture_cli_probe_is_profile_scoped_and_model_blind(tmp_path, monkeypatch, caplog):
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
args = sys.argv[1:]
item = {"id": "item-b", "name": "Fixture", "type": 1, "login": {"password": "fixture-only-password-" + name}}
if args[0] == "unlock":
    assert os.environ["HERMES_BW_MASTER"] == "fixture-master"
    print("fixture-session-" + name)
else:
    assert os.environ["BW_SESSION"] == "fixture-session-" + name
    if args[0] == "status":
        print(json.dumps({"status": "unlocked", "serverUrl": "https://fixture.invalid", "userId": name}))
    elif args[:2] == ["list", "items"]:
        print(json.dumps([item]))
    elif args[:2] in (["list", "organizations"], ["list", "collections"]):
        print("[]")
    elif args[:3] == ["get", "item", "item-b"]:
        print(json.dumps(item))
    else:
        assert args[0] == "sync"
        print("complete")
''')
        binary.chmod(0o700)
        home.joinpath("config.yaml").write_text(json.dumps({"vault": {"bitwarden": {"binary_path": str(binary)}}}))
        with projects_db.connect_closing(home / "projects.db") as conn:
            conn.execute("INSERT INTO projects(id, slug, name, created_at) VALUES ('same-project', 'app', 'App', 0)")
            conn.commit()
    monkeypatch.setattr(server, "_profile_home", lambda name: homes[name])
    previous = secret_scope.is_multiplex_active()
    secret_scope.set_multiplex_active(True)
    ambient = dict(os.environ)
    try:
        for profile in homes:
            wire_result("vault.unlock", profile=profile, name="bitwarden", password="fixture-master")
            wire_result("vault.bitwarden.sync", profile=profile, selection=PERSONAL)
        wire_result("vault.project_access.set", profile="alpha", project_id="same-project", item_id="bw:item-b", enabled=True)
        assert wire_result("vault.project_access.test", profile="alpha", project_id="same-project", item_id="bw:item-b") == {"success": True, "operation": "local_auth_probe"}
        assert call("vault.project_access.test", profile="beta", project_id="same-project", item_id="bw:item-b")["error"]["code"] == 5095
        wire_result("vault.lock", profile="alpha", name="bitwarden")
        assert call("vault.project_access.test", profile="alpha", project_id="same-project", item_id="bw:item-b")["error"]["code"] == 5095
        assert get_hermes_home() == launch
        assert dict(os.environ) == ambient
        assert not launch.joinpath("projects.db").exists()
        for home in homes.values():
            persisted = b"".join(p.read_bytes() for p in home.glob("projects.db*"))
            assert b"fixture-only-password-" not in persisted
        assert "fixture-only-password-" not in caplog.text
    finally:
        for profile in homes:
            call("vault.lock", profile=profile, name="bitwarden")
        secret_scope.set_multiplex_active(previous)
