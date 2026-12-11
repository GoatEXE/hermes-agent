"""CLI provisioning must be credential-free before the legacy transport binds a profile."""
import os
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import pm
from hermes_constants import get_hermes_home
from tui_gateway import server
from tui_gateway.ws_legacy_fallback import dispatch_legacy, legacy_fallback_allowed


@pytest.fixture
def homes(tmp_path, monkeypatch):
    from agent import secret_scope
    from tui_gateway import launch_profile_policy

    launch = tmp_path / ".hermes"
    secondary = launch / "profiles" / "secondary"
    secondary.mkdir(parents=True)
    for home in (launch, secondary):
        (home / "config.yaml").write_text("{}\n")
        (home / ".env").write_text("INSTALL_FIXTURE_KEY=fixture-only\n")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(launch))
    monkeypatch.setattr(server, "_hermes_home", launch)
    monkeypatch.setattr(server, "_served_profile_homes", set())
    monkeypatch.setattr(launch_profile_policy, "_snapshot", None)
    previous = secret_scope.is_multiplex_active()
    yield launch, secondary
    secret_scope.set_multiplex_active(previous)


def call(profile_home, method, params):
    from gateway.runtime_bootstrap import _PURPOSE_CAPABILITIES

    actor = SimpleNamespace(profile_id=str(profile_home), capabilities=_PURPOSE_CAPABILITIES["interactive"])
    assert legacy_fallback_allowed(actor, method)
    frames, done = [], threading.Event()
    transport = SimpleNamespace(write=lambda frame: frames.append(frame) or done.set() or True)
    reply = dispatch_legacy(server, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, transport, actor)
    if reply is None:
        assert done.wait(10), "legacy worker did not finish"
        reply = frames[0]
    return reply


@pytest.mark.parametrize("route", ["explicit-secondary", "secondary-ticket"])
@pytest.mark.parametrize("forbidden_operation", ["hydration", "dotenv"])
def test_install_transport_never_loads_credentials(homes, monkeypatch, route, forbidden_operation):
    from agent.secret_scope import get_secret

    launch, secondary = homes
    seen = []
    binary = secondary / "managed-bw"
    binary.write_text("fixture package binary; never executed\n")
    binary.chmod(0o755)

    def forbidden(*args, **kwargs):
        pytest.fail(f"transport attempted forbidden {forbidden_operation}")

    # Isolate .env reads from hydration so each regression has its own RED oracle.
    monkeypatch.setattr("hermes_cli.env_loader.hydrate_profile_secret_sources",
                        forbidden if forbidden_operation == "hydration" else lambda *a, **k: None)
    monkeypatch.setattr("agent.secret_scope.load_env_file", forbidden)

    def ensure(name, *, explicit):
        seen.append((name, explicit, get_hermes_home(), get_secret("INSTALL_FIXTURE_KEY")))

    monkeypatch.setattr(pm, "ensure", ensure)
    monkeypatch.setattr(pm, "installed_package", lambda name: SimpleNamespace(binary=binary))
    monkeypatch.setattr("agent.vault_backends.base.is_installed", lambda name: True)
    actor_home = launch if route == "explicit-secondary" else secondary
    params = {"profile": "secondary"} if route == "explicit-secondary" else {}
    before = dict(os.environ)
    assert call(actor_home, "vault.bitwarden.install", params)["result"] == {"installed": True}
    assert seen == [("bw", True, secondary, None)]
    assert get_hermes_home() == launch
    environment_unchanged = dict(os.environ) == before
    assert environment_unchanged, "install transport changed the parent environment"


@pytest.mark.parametrize("route", ["explicit-secondary", "secondary-ticket"])
def test_ordinary_transport_keeps_profile_hydration(homes, monkeypatch, route):
    from agent.secret_scope import get_secret

    launch, secondary = homes
    hydrated, seen = [], []
    monkeypatch.setattr("hermes_cli.env_loader.hydrate_profile_secret_sources", lambda home: hydrated.append(Path(home)))

    def probe(rid, params):
        seen.append((get_hermes_home(), get_secret("INSTALL_FIXTURE_KEY")))
        return server._ok(rid, {})

    monkeypatch.setitem(server._methods, "probe.install-transport", probe)
    actor_home = launch if route == "explicit-secondary" else secondary
    params = {"profile": "secondary"} if route == "explicit-secondary" else {}
    assert "result" in call(actor_home, "probe.install-transport", params)
    assert hydrated == [secondary]
    assert seen == [(secondary, "fixture-only")]


def test_install_still_requires_full_interactive_grant():
    for capabilities in ((), {"worker:adopt"}):
        assert not legacy_fallback_allowed(SimpleNamespace(capabilities=capabilities), "vault.bitwarden.install")


@pytest.mark.parametrize("route", ["missing-explicit", "vanished-ticket"])
def test_unavailable_install_profile_is_refused_before_provisioning(homes, monkeypatch, route):
    launch, _ = homes

    def forbidden(*args, **kwargs):
        pytest.fail("unavailable profile reached provisioning or credential loading")

    monkeypatch.setattr(pm, "ensure", forbidden)
    monkeypatch.setattr("hermes_cli.env_loader.hydrate_profile_secret_sources", forbidden)
    monkeypatch.setattr("agent.secret_scope.load_env_file", forbidden)
    actor_home = launch if route == "missing-explicit" else launch / "profiles" / "gone"
    params = {"profile": "missing"} if route == "missing-explicit" else {}
    assert call(actor_home, "vault.bitwarden.install", params)["error"]["code"] == 4064
