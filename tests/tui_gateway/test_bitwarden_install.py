"""Explicit CLI provisioning is profile-scoped and never accesses a vault."""
from pathlib import Path
from types import SimpleNamespace

import pytest

import pm
from hermes_constants import get_hermes_home
from tui_gateway import server
from tests.pm.test_security_consumers import consumer_store as consumer_store  # noqa: PLC0414 -- pytest fixture alias
from tests.pm._range_server import dl_server as dl_server  # noqa: PLC0414 -- pytest fixture alias


@pytest.fixture
def package(tmp_path, monkeypatch):
    binary = tmp_path / "managed-bw"
    calls = []

    def ensure(name, *, explicit=False):
        calls.append((name, explicit, get_hermes_home()))
        binary.write_text("#!/bin/sh\nexit 99\n")
        binary.chmod(0o755)

    monkeypatch.setattr(pm, "ensure", ensure)
    monkeypatch.setattr(pm, "installed_package", lambda name: SimpleNamespace(binary=binary) if binary.exists() else None)
    monkeypatch.setattr("hermes_platform.resolver.locate_command", lambda *a, **k: SimpleNamespace(found=False))
    return binary, calls


def call(**params):
    return server._methods["vault.bitwarden.install"](1, params)


def test_explicit_install_verifies_selected_package_and_preserves_disabled_state(package):
    from hermes_cli.config import load_config, save_config

    cfg = load_config()
    cfg["vault"]["bitwarden"]["enabled"] = False
    save_config(cfg)
    before = (get_hermes_home() / "config.yaml").read_bytes()
    assert call() == {"jsonrpc": "2.0", "id": 1, "result": {"installed": True}}
    assert package[1] == [("bw", True, get_hermes_home())]
    assert (get_hermes_home() / "config.yaml").read_bytes() == before
    rows = server._methods["vault.sources"](2, {})["result"]["sources"]
    bitwarden = next(row for row in rows if row["name"] == "bitwarden")
    assert bitwarden["installed"] and not bitwarden["enabled"] and not bitwarden["unlocked"]
    assert "vault.bitwarden.install" in server._LONG_HANDLERS


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("sealed", [False, True])
def test_rpc_installs_pinned_fixture_through_real_pm_and_status_stays_passive(consumer_store, monkeypatch, sealed):
    import sys

    from pm import paths
    from pm.store import tree_digest
    from tests.pm._range_server import RangeHandler
    from tests.pm.test_bw_package import pin_bw
    from tests.tui_gateway.test_bitwarden_project_access import wire_result

    monkeypatch.setenv("PATH", "")
    payload = (f"#!{sys.executable}\nimport sys\nassert sys.argv[1:] == ['--version']\nprint('fixture')\n").encode()
    pin_bw(consumer_store, pm.current_target(), payload)
    bundled_store = paths.store_root()
    if sealed:
        (bundled_store.parent / "manifest.json").write_text("{}")
    before = tree_digest(bundled_store)
    config = get_hermes_home() / "config.yaml"
    assert not config.exists()
    assert pm.installed_package("bw") is None
    assert wire_result("vault.bitwarden.install") == {"installed": True}
    selected = pm.installed_package("bw")
    assert selected is not None
    if sealed:
        assert paths.writable_store_root() == get_hermes_home() / "tools"
        assert selected.binary.is_relative_to(paths.writable_store_root())
        assert not selected.binary.is_relative_to(bundled_store)
        assert tree_digest(bundled_store) == before
    assert not config.exists()
    requests = list(RangeHandler.ranges_seen)
    assert requests
    rows = server._methods["vault.sources"](2, {})["result"]["sources"]
    assert next(row for row in rows if row["name"] == "bitwarden")["installed"]
    assert RangeHandler.ranges_seen == requests


@pytest.mark.parametrize("profile", [None, "secondary"])
def test_installer_never_loads_profile_secrets_or_external_sources(package, monkeypatch, tmp_path, profile):
    secondary = tmp_path / "secondary-no-secrets"
    secondary.mkdir()
    monkeypatch.setattr(server, "_profile_home", lambda name: secondary)

    def forbidden(*args, **kwargs):
        pytest.fail("installer attempted to hydrate or read profile secrets")

    monkeypatch.setattr("hermes_cli.env_loader.hydrate_profile_secret_sources", forbidden)
    monkeypatch.setattr("agent.secret_scope.load_env_file", forbidden)
    expected_home = secondary if profile else get_hermes_home()
    assert call(**({"profile": profile} if profile else {}))["result"] == {"installed": True}
    assert package[1] == [("bw", True, expected_home)]


def test_install_worker_does_not_hold_the_ordered_rpc_reader(package, monkeypatch):
    from threading import Event
    from tests.tui_gateway.test_bitwarden_project_access import Wire

    entered, release = Event(), Event()
    ensure = pm.ensure

    def blocked(*args, **kwargs):
        entered.set()
        assert release.wait(10), "test did not release installer"
        return ensure(*args, **kwargs)

    monkeypatch.setattr(pm, "ensure", blocked)
    installer, status = Wire(), Wire()
    try:
        assert server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "vault.bitwarden.install", "params": {}}, installer) is None
        assert entered.wait(10), "install worker did not start"
        response = server.dispatch({"jsonrpc": "2.0", "id": 2, "method": "vault.sources", "params": {}}, status)
        if response is None:
            assert status.event.wait(10), "status was blocked by installation"
            response = status.response
        assert "result" in response
        assert not installer.event.is_set()
    finally:
        release.set()
        assert installer.event.wait(10), "install worker did not finish"
    assert installer.response["result"] == {"installed": True}


@pytest.mark.parametrize("state", ["missing", pytest.param("nonexecutable", marks=pytest.mark.platforms("posix")), "directory"])
def test_install_rejects_unusable_selected_binary(package, monkeypatch, state):
    binary, _ = package
    if state == "nonexecutable":
        binary.write_text("not executable")
        binary.chmod(0o600)
    elif state == "directory":
        binary.mkdir()
    monkeypatch.setattr(pm, "ensure", lambda *a, **kw: None)
    assert call()["error"] == {"code": 5095, "message": "Bitwarden CLI installation failed; try again"}


def test_broken_override_is_not_rewritten_or_ignored(package):
    from hermes_cli.config import load_config, save_config

    cfg = load_config()
    cfg["vault"]["bitwarden"]["binary_path"] = "/missing/configured-bw"
    save_config(cfg)
    before = (get_hermes_home() / "config.yaml").read_bytes()
    assert call()["error"] == {"code": 5095, "message": "Bitwarden CLI installed but not detected; check the configured vault.bitwarden.binary_path override"}
    assert (get_hermes_home() / "config.yaml").read_bytes() == before


def test_install_failure_is_fixed_and_retry_is_explicit(package, monkeypatch, caplog):
    ensure = pm.ensure

    def fail(*a, **kw):
        raise RuntimeError("sensitive raw stdout")

    monkeypatch.setattr(pm, "ensure", fail)
    assert call()["error"] == {"code": 5095, "message": "Bitwarden CLI installation failed; try again"}
    assert "sensitive raw stdout" not in caplog.text
    monkeypatch.setattr(pm, "ensure", ensure)
    assert call()["result"] == {"installed": True}


def test_profile_running_elsewhere_is_refused_before_pm(package, monkeypatch):
    monkeypatch.setattr("hermes_cli.profiles_run_elsewhere.run_elsewhere_refusal", lambda: "private marker detail")
    assert call()["error"] == {"code": 5095, "message": "Bitwarden CLI installation unavailable; this profile runs elsewhere"}
    assert package[1] == []


@pytest.mark.parametrize("key", ["url", "package", "path", "command", "password"])
def test_wire_rejects_non_profile_parameters_before_install(package, key):
    from tests.tui_gateway.test_bitwarden_project_access import Wire

    wire = Wire()
    response = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "vault.bitwarden.install", "params": {key: "forbidden"}}, wire)
    if response is None:
        assert wire.event.wait(10), "RPC worker did not answer"
        response = wire.response
    assert response["error"]["code"] == 4000
    assert package[1] == []


def test_install_and_detection_use_the_worker_profile_without_mutating_environment(tmp_path, monkeypatch):
    import os

    from agent import secret_scope
    from tests.tui_gateway.test_bitwarden_project_access import wire_result

    launch = tmp_path / "launch"
    launch.mkdir()
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(launch))
    secondary = tmp_path / "secondary"
    secondary.mkdir()
    monkeypatch.setattr(server, "_profile_home", lambda name: secondary)
    calls = []

    def ensure(name, *, explicit):
        home = get_hermes_home()
        calls.append((name, explicit, home))
        binary = home / "bw"
        binary.write_text("#!/bin/sh\nexit 99\n")
        binary.chmod(0o755)

    monkeypatch.setattr(pm, "ensure", ensure)
    monkeypatch.setattr(pm, "installed_package", lambda name: SimpleNamespace(binary=get_hermes_home() / "bw"))
    monkeypatch.setattr("hermes_platform.resolver.locate_command", lambda *a, **kw: SimpleNamespace(found=False))
    previous = secret_scope.is_multiplex_active()
    secret_scope.set_multiplex_active(True)
    ambient = dict(os.environ)
    try:
        assert wire_result("vault.bitwarden.install") == {"installed": True}
        assert wire_result("vault.bitwarden.install", profile="secondary") == {"installed": True}
        assert calls == [("bw", True, launch), ("bw", True, secondary)]
        assert get_hermes_home() == launch
        environment_unchanged = dict(os.environ) == ambient
        assert environment_unchanged, "install changed the parent environment"
    finally:
        secret_scope.set_multiplex_active(previous)
