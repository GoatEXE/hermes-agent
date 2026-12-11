"""Password Manager CLI is part of the managed desktop runtime, not bws."""
from __future__ import annotations

from pathlib import Path
import hashlib
import io
import os
import sys
import zipfile

import pm
import pytest

from tests.pm.test_security_consumers import consumer_store as consumer_store  # noqa: PLC0414 -- pytest fixture import must survive F811 shadowing
from tests.pm._range_server import RangeHandler, url
from tests.pm._range_server import dl_server as dl_server  # noqa: PLC0414 -- pytest fixture import must survive F811 shadowing

from pm import paths
from pm.build_operations import stage_tools
from pm.client import stage_only
from pm.lock import Lockfile
from pm.security_packages import Bw
from pm.registry import all_packages, get_package, source_install_packages
from pm.store import ALL_TARGETS

SUPPORTED = ("darwin-arm64", "darwin-x64", "win32-x64", "linux-x64", "linux-arm64")
FIXTURE_GPL = b"GNU GENERAL PUBLIC LICENSE\nVersion 3 fixture\n"


def pin_bw(server, target, payload, *, bad_hash=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("bw.exe" if target.startswith("win32") else "bw", payload)
    raw = buffer.getvalue()
    route = f"/bw-{target}.zip"
    RangeHandler.payloads[route] = raw
    license_route = "/source/LICENSE_GPL.txt"
    RangeHandler.payloads[license_route] = FIXTURE_GPL
    lock = Lockfile(paths.lockfile_path())
    lock.set_pin("bw", "2026.11.1", {target: [{
        "url": url(server, route),
        "sha256": "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest(),
    }, {
        "url": url(server, license_route),
        "sha256": hashlib.sha256(FIXTURE_GPL).hexdigest(),
    }]})
    lock.save()


@pytest.mark.platforms("posix")
def test_bw_cold_install_probes_only_an_isolated_home(consumer_store, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("BW_SESSION", "must-not-reach-probe")
    real_appdata = tmp_path / "untouched-appdata"
    monkeypatch.setenv("BITWARDENCLI_APPDATA_DIR", str(real_appdata))
    payload = (
        f"#!{sys.executable}\nimport os,pathlib,sys\n"
        "assert sys.argv[1:] == ['--version']\n"
        "assert 'BW_SESSION' not in os.environ\n"
        f"assert os.environ['BITWARDENCLI_APPDATA_DIR'] != {str(real_appdata)!r}\n"
        "home=pathlib.Path(os.environ['HOME'])\n"
        "assert home.is_dir()\n"
        "assert os.environ['APPDATA'] == str(home)\n"
        "assert os.environ['XDG_CONFIG_HOME'] == str(home)\n"
        "(home / 'probe-created-state').write_text('isolated')\n"
        "print('fixture')\n"
    ).encode()
    pin_bw(consumer_store, pm.current_target(), payload)
    assert pm.installed_package("bw") is None
    pm.ensure("bw", explicit=True)
    selected = pm.installed_package("bw")
    assert selected and os.access(selected.binary, os.X_OK)
    assert selected.binary.name == "bw"
    payload_store = stage_tools(["bw"], source_store=paths.store_root(),
                                out=tmp_path / "native-payload-tools", target=pm.current_target())
    for notice in ("COPYING", "SOURCE.txt"):
        assert (payload_store / selected.path.name / notice).read_bytes() == (selected.path / notice).read_bytes()
    assert not real_appdata.exists()
    facts_before = paths.facts_path().read_bytes()
    requests = list(RangeHandler.ranges_seen)
    assert pm.installed_package("bw") == selected
    assert paths.facts_path().read_bytes() == facts_before
    assert RangeHandler.ranges_seen == requests
    pin_bw(consumer_store, pm.current_target(), payload + b"# changed\n", bad_hash=True)
    with pytest.raises(pm.InstallError, match="[Hh]ash|[Cc]hecksum|sha256"):
        pm.ensure("bw", explicit=True)
    assert pm.installed_package("bw", allow_outdated=True) == selected


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("target", SUPPORTED)
def test_bw_fixture_archives_cross_stage_without_path(consumer_store, monkeypatch, target):
    monkeypatch.setenv("PATH", "")
    payload = (f"#!{sys.executable}\nimport sys\n"
               f"sys.exit({0 if target == pm.current_target() else 42})\n").encode()
    pin_bw(consumer_store, target, payload)
    entry = stage_only("bw", target)
    package = get_package("bw")
    assert isinstance(package, Bw)
    binary = package.binary(entry, target)
    assert binary is not None
    assert binary.read_bytes() == payload
    assert os.access(binary, os.X_OK)
    assert (entry / "COPYING").read_bytes() == FIXTURE_GPL
    notice = (entry / "SOURCE.txt").read_text()
    version = Lockfile(paths.lockfile_path()).version("bw")
    assert version is not None
    revision = package.source_revisions[version]
    assert "Bitwarden" in notice and version in notice and "GPL" in notice
    assert f"https://github.com/bitwarden/clients/archive/{revision}.tar.gz" in notice
    assert package.verify(entry, target) == ""
    # Cross-staging must not publish a host selection.
    assert pm.installed_package("bw") is None
    assert RangeHandler.ranges_seen


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("missing", ["COPYING", "SOURCE.txt"])
def test_bw_verification_rejects_missing_distribution_notices(consumer_store, monkeypatch, missing):
    monkeypatch.setenv("PATH", "")
    target = "win32-x64"  # Cross-staged bytes must never execute on this POSIX host.
    pin_bw(consumer_store, target, b"fixture executable")
    entry = stage_only("bw", target)
    (entry / missing).unlink()
    assert missing in get_package("bw").verify(entry, target)


@pytest.mark.platforms("posix")
@pytest.mark.parametrize("failure", ["unlocked-license", "corrupt-license"])
def test_bw_license_failure_never_publishes(consumer_store, monkeypatch, failure):
    monkeypatch.setenv("PATH", "")
    target = "win32-x64"
    pin_bw(consumer_store, target, b"fixture executable")
    if failure == "unlocked-license":
        lock = Lockfile(paths.lockfile_path())
        lock.set_pin("bw", "2026.11.1", {target: lock.artifacts("bw", target)[:1]})
        lock.save()
    else:
        RangeHandler.payloads["/source/LICENSE_GPL.txt"] = b"tampered companion"
    with pytest.raises(pm.InstallError, match="[Hh]ash|[Cc]hecksum|sha256|license"):
        stage_only("bw", target)
    assert pm.installed_package("bw") is None
    assert not list(paths.store_root().glob("bw-*"))


@pytest.mark.parametrize("target", ALL_TARGETS)
def test_bw_required_roots_have_official_pins(target, monkeypatch):
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr("pm.store.current_target", lambda: target)
    package = get_package("bw")
    assert isinstance(package, Bw)
    lock = Lockfile(paths.lockfile_path())
    if target not in SUPPORTED:
        assert package.missing_reason(target)
        assert "bw" not in source_install_packages(all_packages())
        assert not lock.artifacts("bw", target)
        return
    assert not package.is_optional(target)
    assert package.missing_reason(target) is None
    assert "bw" in source_install_packages(all_packages())
    version = lock.version("bw")
    artifacts = lock.artifacts("bw", target)
    assert version and artifacts
    assert Path(artifacts[0]["url"]).name.startswith("bw-oss-")
    revision = package.source_revisions[version]
    assert len(revision) == 40 and all(c in "0123456789abcdef" for c in revision)
    assert artifacts[1]["url"] == f"https://raw.githubusercontent.com/bitwarden/clients/{revision}/LICENSE_GPL.txt"
    assert [artifact["url"] for artifact in artifacts] == package.fetch_urls(version, target)
    assert all(artifact["sha256"] for artifact in artifacts)
    assert package.binary(Path("entry"), target) == Path("entry") / ("bw.exe" if target.startswith("win32") else "bw")
