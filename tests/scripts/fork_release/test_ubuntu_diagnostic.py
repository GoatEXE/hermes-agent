"""Diagnostic package admission is independent of the host running these tests."""
import hashlib
import json
from pathlib import Path

import pytest


@pytest.mark.parametrize("change", [None, {"schemaVersion": True}, {"sourceCommit": "A" * 40},
                                    {"sha256": "a" * 63}, {"artifact": "../preview.deb"},
                                    {"repository": "NousResearch/hermes-agent"},
                                    {"unexpected": "ignored?"}])
def test_manifest_requires_exact_fork_package_schema(change):
    from scripts.fork_release.ubuntu_diagnostic import parse_manifest

    raw = {"schemaVersion": 1, "repository": "GoatEXE/hermes-agent", "sourceCommit": "e" * 40,
           "artifact": "Preview-0.0.0-nightly.20261209181421-linux-amd64.deb", "sha256": "b" * 64,
           "configSha256": "c" * 64, "displayVersion": "0.0.0-nightly.20261209181421",
           "stagingTag": "ubuntu-deb-verification-20261209"}
    if change is None:
        assert parse_manifest(raw).source_commit == raw["sourceCommit"]
    else:
        with pytest.raises(ValueError):
            parse_manifest(raw | change)


@pytest.mark.parametrize("mutation", [None, "artifact-digest", "config-digest", "symlink", "work-exists",
                                      "receipt-exists", "relative", "overlap"])
def test_admission_binds_exact_bytes_to_fresh_disjoint_paths(tmp_path, mutation):
    from scripts.fork_release.ubuntu_diagnostic import admit_inputs

    config_path = Path(__file__).resolve().parents[3] / "scripts/fork_release/distribution.json"
    artifact = tmp_path / "Preview-0.0.0-nightly.20261209181421-linux-amd64.deb"
    artifact.write_bytes(b"diagnostic fixture, not a DEB")
    raw = {"schemaVersion": 1, "repository": "GoatEXE/hermes-agent", "sourceCommit": "e" * 40,
           "artifact": artifact.name, "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
           "configSha256": hashlib.sha256(config_path.read_bytes()).hexdigest(),
           "displayVersion": "0.0.0-nightly.20261209181421", "stagingTag": "ubuntu-deb-verification-20261209"}
    work, out = tmp_path / "work", tmp_path / "receipt.json"
    def replace_with_symlink():
        target = artifact.with_suffix(".real")
        artifact.rename(target)
        artifact.symlink_to(target)
    mutations = {"artifact-digest": lambda: artifact.write_bytes(b"changed"),
                 "config-digest": lambda: raw.update(configSha256="0" * 64),
                 "symlink": replace_with_symlink, "work-exists": work.mkdir,
                 "receipt-exists": lambda: out.write_text("do not overwrite")}
    if mutation in mutations:
        mutations[mutation]()
    work, out = {"relative": (Path("relative-work"), out),
                 "overlap": (work, work / "receipt.json")}.get(mutation, (work, out))
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(raw))
    kwargs = dict(artifact=artifact, work=work, out=out, manifest_path=manifest, config_path=config_path)
    if mutation is None:
        admitted = admit_inputs(**kwargs)
        assert admitted.manifest.sha256 == raw["sha256"]
        assert not work.exists() and not out.exists()
    else:
        with pytest.raises(ValueError):
            admit_inputs(**kwargs)


@pytest.mark.parametrize("mutation", [None, "archive-package", "installed-package", "archive-architecture",
                                      "installed-architecture", "archive-version", "installed-version", "status"])
def test_debian_metadata_matches_observed_prerelease_without_changing_display_tokens(mutation):
    from scripts.fork_release.ubuntu_diagnostic import validate_debian_metadata

    display_version = "0.0.0-nightly.20261209181421"
    # Actual dpkg-deb -W / installed dpkg-query Version observed by the parent.
    fields = ["hermesbitwardenpreview", "0.0.0~nightly.20261209181421", "amd64"]
    metadata, installed = fields.copy(), fields + ["install ok installed"]
    changes = {"archive-package": (metadata, 0, "hermes"),
               "installed-package": (installed, 0, "hermes"),
               "archive-architecture": (metadata, 2, "arm64"),
               "installed-architecture": (installed, 2, "arm64"),
               "archive-version": (metadata, 1, display_version),
               "installed-version": (installed, 1, display_version),
               "status": (installed, 3, "deinstall ok config-files")}
    if mutation is not None:
        target, index, value = changes[mutation]
        target[index] = value
        with pytest.raises(ValueError):
            validate_debian_metadata("\t".join(metadata).encode(), "\t".join(installed).encode(), display_version)
    else:
        validate_debian_metadata("\t".join(metadata).encode(), "\t".join(installed).encode(), display_version)
        assert display_version == "0.0.0-nightly.20261209181421"


@pytest.mark.parametrize("filename_length,digits,accepted", [(255, 14, True), (256, 14, False),
                                                           (100, 18, True), (100, 19, False)])
def test_manifest_bounds_preserve_accepted_tokens(filename_length, digits, accepted):
    from scripts.fork_release.ubuntu_diagnostic import parse_manifest

    display_version = "0.0.0-nightly." + "1" * digits
    suffix = "-" + display_version + "-linux-amd64.deb"
    artifact = "P" * (filename_length - len(suffix)) + suffix
    raw = {"schemaVersion": 1, "repository": "GoatEXE/hermes-agent", "sourceCommit": "e" * 40,
           "artifact": artifact, "sha256": "b" * 64, "configSha256": "c" * 64,
           "displayVersion": display_version, "stagingTag": "ubuntu-deb-verification-20261209"}
    if accepted:
        manifest = parse_manifest(raw)
        assert manifest.artifact == artifact and manifest.display_version == display_version
    else:
        with pytest.raises(ValueError):
            parse_manifest(raw)
