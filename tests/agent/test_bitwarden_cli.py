"""Passive Bitwarden CLI discovery agrees with the executable used by the backend."""

import builtins
import io
from pathlib import Path
import subprocess

import pytest


@pytest.fixture
def vault_home(tmp_path, monkeypatch):
    home = tmp_path / "fresh profile"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("HERMES_RUNTIME_DIR", str(home / "tools"))
    monkeypatch.setenv("PATH", "")
    monkeypatch.delenv("TERMUX_VERSION", raising=False)
    monkeypatch.setattr(Path, "home", lambda: home)

    from agent.vault_backends import base
    from agent.vault_backends.bitwarden import BitwardenLoginBackend
    import pm

    def forbidden(*args, **kwargs):
        pytest.fail("discovery must not acquire packages, invoke CLIs or hydrate secrets")

    monkeypatch.setattr(pm, "ensure", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr("hermes_cli.env_loader.hydrate_profile_secret_sources", forbidden)
    monkeypatch.setattr("agent.secret_sources.registry._fetch_with_timeout", forbidden)
    return home, base, BitwardenLoginBackend


@pytest.fixture
def managed_bw(vault_home):
    import pm
    from pm import paths

    lock = pm.Lockfile(paths.lockfile_path())
    target = pm.current_target()
    package = pm.get_package("bw")
    if package.missing_reason(target) is not None:
        pytest.skip("host has no managed Bitwarden package")
    store = pm.Store(paths.store_root())
    version = lock.version("bw")
    assert version is not None
    artifacts = lock.artifacts("bw", target)
    assert artifacts
    entry = store.entry(package.store_entry(version, target))
    binary = package.binary(entry, target)
    assert binary is not None
    binary.parent.mkdir(parents=True)
    binary.write_text("fixture only; never executed", encoding="utf-8")
    binary.chmod(0o755)
    pm.Facts(paths.facts_path()).record(
        "bw", version, entry.name, package.env(entry, target), store.root,
        target=target, artifacts=[a["sha256"] for a in artifacts],
    )
    selected = pm.installed_package("bw")
    assert selected is not None and selected.binary == binary
    return binary


def test_managed_bw_detected_without_path_config_or_account(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    account_dir = home / "unread account"
    account_dir.mkdir()
    monkeypatch.setenv("BITWARDENCLI_APPDATA_DIR", str(account_dir))

    def forbid_account_read(original):
        def checked(file, *args, **kwargs):
            if isinstance(file, (str, Path)) and Path(file).is_relative_to(account_dir):
                pytest.fail("discovery must not inspect the Bitwarden account")
            return original(file, *args, **kwargs)
        return checked

    monkeypatch.setattr(builtins, "open", forbid_account_read(builtins.open))
    monkeypatch.setattr(io, "open", forbid_account_read(io.open))
    assert not (home / "config.yaml").exists()
    assert base.is_installed("bitwarden") is True
    assert base.is_enabled("bitwarden") is True
    assert backend()._bw() == managed_bw
    assert not (home / "config.yaml").exists()


def test_broken_explicit_path_never_falls_back(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    explicit = str(home / "missing-bw")
    monkeypatch.setattr("hermes_cli.config.load_config_readonly", lambda: {
        "vault": {"bitwarden": {"binary_path": explicit}}})
    assert base.is_installed("bitwarden") is False
    with pytest.raises(RuntimeError, match="Bitwarden CLI"):
        backend({"binary_path": explicit})._bw()


def test_missing_cli_is_not_installed_or_acquired(vault_home):
    _, base, backend = vault_home
    assert base.is_installed("bitwarden") is False
    assert base.is_enabled("bitwarden") is False
    with pytest.raises(RuntimeError, match="Bitwarden CLI"):
        backend()._bw()


def test_disabled_manager_stays_disabled_when_managed(vault_home, managed_bw, monkeypatch):
    _, base, _ = vault_home
    monkeypatch.setattr("hermes_cli.config.load_config_readonly", lambda: {
        "vault": {"bitwarden": {"enabled": False}}})
    assert base.is_installed("bitwarden") is True
    assert base.is_enabled("bitwarden") is False
    assert all(b.name != "bitwarden" for b in base.enabled_backends())


def test_existing_path_cli_wins_over_managed(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    executable = home / "user bin" / managed_bw.name
    executable.parent.mkdir()
    executable.write_text("fixture only; never executed", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(executable.parent))
    assert base.is_installed("bitwarden") is True
    assert backend()._bw() == executable


def test_explicit_override_wins_over_path_and_managed(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    executable = home / managed_bw.name
    executable.write_text("fixture only; never executed", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(managed_bw.parent))
    cfg = {"binary_path": str(executable)}
    monkeypatch.setattr("hermes_cli.config.load_config_readonly", lambda: {"vault": {"bitwarden": cfg}})
    assert base.is_installed("bitwarden") is True
    assert backend(cfg)._bw() == executable


def test_enabled_backend_and_project_access_use_managed_bw(vault_home, managed_bw):
    _, base, _ = vault_home
    from agent.vault_backends import project_access

    selected = next(b for b in base.enabled_backends() if b.name == "bitwarden")
    assert selected._bw() == managed_bw
    assert project_access._backend()._bw() == managed_bw


def test_discovery_does_not_cache_removed_binary(vault_home, managed_bw):
    _, base, backend = vault_home
    assert base.is_installed("bitwarden") is True
    assert backend()._bw() == managed_bw
    managed_bw.unlink()
    assert base.is_installed("bitwarden") is False
    with pytest.raises(RuntimeError, match="Bitwarden CLI"):
        backend()._bw()


def test_discovery_follows_current_tool_store(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    assert base.is_installed("bitwarden") is True
    assert backend()._bw() == managed_bw
    with monkeypatch.context() as other:
        other.setenv("HERMES_HOME", str(home / "other profile"))
        other.setenv("HERMES_RUNTIME_DIR", str(home / "other tools"))
        assert base.is_installed("bitwarden") is False
        with pytest.raises(RuntimeError, match="Bitwarden CLI"):
            backend()._bw()
    assert base.is_installed("bitwarden") is True
    assert backend()._bw() == managed_bw


@pytest.mark.platforms("posix")
def test_nonexecutable_explicit_path_never_falls_back(vault_home, managed_bw, monkeypatch):
    home, base, backend = vault_home
    executable = home / "unusable-bw"
    executable.write_text("not executable", encoding="utf-8")
    executable.chmod(0o644)
    cfg = {"binary_path": str(executable)}
    monkeypatch.setattr("hermes_cli.config.load_config_readonly", lambda: {"vault": {"bitwarden": cfg}})
    assert base.is_installed("bitwarden") is False
    with pytest.raises(RuntimeError, match="Bitwarden CLI"):
        backend(cfg)._bw()
