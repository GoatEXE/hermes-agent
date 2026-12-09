"""GitHub distributions bind their config bytes and release identity to preparation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from tests.scripts.test_desktop_preparation import _project
from scripts.bundles.desktop_prepare import BuildRequest


def config():
    return {
        "schemaVersion": 1, "type": "github-releases", "repository": "Example/preview",
        "channel": "nightly", "requireSignatures": False,
        "identity": {
            "appId": "com.example.preview", "displayName": "Example Preview",
            "appNamePascal": "ExamplePreview", "artifactNamePascal": "ExamplePreview",
            "windowsExecutableName": "example-preview", "cliName": "example-preview",
        },
        "isolation": {"dataDirSuffix": "-example-preview"},
    }


def test_preparation_pins_distribution_bytes_and_explicit_semver_tag(tmp_path):
    source, commit = _project(tmp_path)
    path = tmp_path / "distribution.json"
    path.write_text(json.dumps(config()))
    request = BuildRequest.create(source, tag="v1.2.3-nightly.17", commit=commit,
                                  variant="bundled", work=tmp_path / "work", cache=tmp_path / "cache",
                                  bundle_env={}, distribution_config=path)
    assert request.version == "1.2.3-nightly.17"
    assert request.distribution["config"] == config()
    restored = BuildRequest.from_data(request.data())
    assert restored.identity_digest() == request.identity_digest()
    from dataclasses import replace
    with pytest.raises(ValueError, match="distribution request"):
        replace(request, version="9.9.9").validate_channel()
    path.write_text(json.dumps(config(), indent=2))
    with pytest.raises(ValueError, match="distribution config changed"):
        restored.validate_channel()


@pytest.mark.parametrize("field,value", [
    ("repository", "https://github.com/Example/preview"),
    ("channel", "../stable"), ("requireSignatures", "false"),
    ("isolation", {"dataDirSuffix": ""}),
    ("identity", {"appId": "com.example.preview"}),
    ("type", "generic"), ("feedUrl", "https://other.test"),
])
def test_distribution_rejects_ambiguous_or_redirectable_configuration(tmp_path, field, value):
    from scripts.bundles.distribution import load_distribution

    data = config()
    data[field] = value
    path = tmp_path / "distribution.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="distribution"):
        load_distribution(path)


def test_distribution_defaults_clear_normal_home_registry_and_shared_auth(tmp_path):
    source, commit = _project(tmp_path)
    path = tmp_path / "distribution.json"
    path.write_text(json.dumps(config()))
    request = BuildRequest.create(source, tag="v1.2.3-nightly.17", commit=commit,
                                  variant="bundled", work=tmp_path / "work", cache=tmp_path / "cache",
                                  bundle_env={}, distribution_config=path)
    assert request.bundle_env == {
        "HERMES_HOME": None, "HERMES_SHARED_AUTH_DIR": None,
        "HERMES_DESKTOP_USER_DATA_DIR": None, "HERMES_DATA_DIR_SUFFIX": "-example-preview",
    }


@pytest.mark.parametrize("layout,message", [
    ("equal", "must be separate"),
    ("nested", "must be separate"),
    ("contains-source", "must not contain the source checkout"),
])
def test_preparation_preserves_output_root_guards(tmp_path, layout, message):
    source, commit = _project(tmp_path)
    roots = {
        "equal": (tmp_path / "work", tmp_path / "work"),
        "nested": (tmp_path / "work", tmp_path / "work/cache"),
        "contains-source": (source, tmp_path / "cache"),
    }
    work, cache = roots[layout]
    with pytest.raises(ValueError, match=message):
        BuildRequest.create(source, tag=None, commit=commit, variant="light", work=work, cache=cache, bundle_env={})


def test_distribution_cli_admits_the_parameter_and_fails_before_acquisition_on_bad_config(tmp_path):
    path = tmp_path / "distribution.json"
    path.write_text('{}')
    home = tmp_path / "home"
    home.mkdir()
    result = subprocess.run([sys.executable, "scripts/bundles/desktop.py", "--distribution-config", str(path),
                             "--commit", "a" * 40, "--tag", "v1.2.3-nightly.1", "--prepare-only"],
                            cwd=Path(__file__).resolve().parents[2], text=True, capture_output=True, check=False,
                            env={**os.environ, "HOME": str(home), "HERMES_HOME": str(home / "hermes")})
    assert result.returncode == 1
    assert "invalid distribution fields" in result.stderr


@pytest.mark.parametrize("target,flag,formats,outputs", [
    ("win32-x64", "--win", ["nsis", "zip"], ["nsis", "portable"]),
    ("darwin-arm64", "--mac", ["dmg", "zip"], ["macos", "macos"]),
    ("linux-x64", "--linux", ["deb"], ["linux"]),
])
def test_distribution_packaging_builds_separate_format_stamps(tmp_path, monkeypatch, target, flag, formats, outputs):
    from scripts.bundles.distribution import packaging as distribution_build

    source, commit = _project(tmp_path)
    file = tmp_path / "distribution.json"
    file.write_text(json.dumps(config()))
    request = BuildRequest.create(source, tag="v1.2.3-nightly.17", commit=commit, variant="bundled",
                                  work=tmp_path / "work", cache=tmp_path / "cache", bundle_env={}, distribution_config=file)
    from dataclasses import replace
    request = replace(request, target=target)
    desktop = source / "apps/desktop"
    (desktop / "assets").mkdir(parents=True)
    icons = tmp_path / "icons"
    (icons / "apps/desktop/assets").mkdir(parents=True)
    prepared = SimpleNamespace(request=request, node=Path("node"), native=tmp_path / "native", packager=tmp_path / "packager.json")
    commands = []
    monkeypatch.setattr(distribution_build, "run", lambda argv, **kwargs: commands.append(argv))
    preparation = distribution_build.preparation_arguments(request)
    assert preparation == ["--distribution-config", str(file),
                           *[arg for fmt in formats for arg in ("--format", fmt)]]
    distribution_build.package_distribution(prepared, {}, icons)
    stamps = [row for row in commands if "scripts/write-build-stamp.mjs" in row]
    builders = [row for row in commands if "scripts/run-electron-builder.mjs" in row]
    assert [row[row.index("--distribution-format") + 1] for row in stamps] == formats
    assert [row[row.index(flag) + 1] for row in builders] == formats
    assert all("msix" not in row for row in builders)
    assert all(str(file) in row for row in builders)
    for row, output in zip(builders, outputs):
        assert f"-c.directories.output=release/{output}" in row
