"""Diagnostic only: locally built DEB, native GitHub-hosted verification, not release acceptance."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tarfile
import traceback
from types import SimpleNamespace

from hermes_platform.host.facts import native_arch, process_arch
from hermes_platform.resolver.core import locate_command
from scripts.bundles.distribution import validate_config
from scripts.fork_release.smoke import admit_actions, make_receipt, sha256_file, validate_install


@dataclass(frozen=True)
class PackageManifest:
    repository: str
    source_commit: str
    artifact: str
    sha256: str
    config_sha256: str
    display_version: str
    staging_tag: str


def parse_manifest(raw: dict) -> PackageManifest:
    fields = {"schemaVersion", "repository", "sourceCommit", "artifact", "sha256", "configSha256",
              "displayVersion", "stagingTag"}
    if (not isinstance(raw, dict) or set(raw) != fields or type(raw["schemaVersion"]) is not int
            or raw["schemaVersion"] != 1 or raw["repository"] != "GoatEXE/hermes-agent"):
        raise ValueError("manifest schema")
    patterns = {"sourceCommit": r"[a-f0-9]{40}", "sha256": r"[a-f0-9]{64}",
                "configSha256": r"[a-f0-9]{64}", "artifact": r"[A-Za-z0-9][A-Za-z0-9._-]*-linux-amd64\.deb",
                "displayVersion": r"0\.0\.0-nightly\.[1-9][0-9]{0,17}",
                "stagingTag": r"ubuntu-deb-verification-[0-9]{8}"}
    if any(not isinstance(raw[key], str) or not re.fullmatch(pattern, raw[key])
           for key, pattern in patterns.items()):
        raise ValueError("manifest fields")
    if len(raw["artifact"]) > 255:
        raise ValueError("manifest artifact length")
    if not raw["artifact"].endswith("-" + raw["displayVersion"] + "-linux-amd64.deb"):
        raise ValueError("manifest version")
    return PackageManifest(raw["repository"], raw["sourceCommit"], raw["artifact"], raw["sha256"],
                           raw["configSha256"], raw["displayVersion"], raw["stagingTag"])


@dataclass(frozen=True)
class DiagnosticRequest:
    artifact: Path
    work: Path
    out: Path
    manifest: PackageManifest
    config_path: Path
    config: dict


def admit_inputs(*, artifact: Path, work: Path, out: Path, manifest_path: Path,
                 config_path: Path) -> DiagnosticRequest:
    inputs = (artifact, manifest_path, config_path)
    if not all(path.is_absolute() for path in (*inputs, work, out)):
        raise ValueError("absolute paths required")
    if any(path.is_symlink() or not path.is_file() for path in inputs):
        raise ValueError("regular inputs required")
    if any(path.exists() or path.is_symlink() for path in (work, out)):
        raise ValueError("fresh output paths required")
    artifact, manifest_path, config_path, work, out = (
        path.resolve() for path in (*inputs, work, out))
    if (any(path.is_relative_to(work) or work.is_relative_to(path) for path in (artifact, manifest_path, config_path))
            or out.is_relative_to(work) or work.is_relative_to(out)
            or any(out == path or path.is_relative_to(out) for path in (artifact, manifest_path, config_path))):
        raise ValueError("disjoint paths required")
    manifest = parse_manifest(json.loads(manifest_path.read_bytes()))
    config_bytes = config_path.read_bytes()
    config = validate_config(json.loads(config_bytes))
    if (artifact.name != manifest.artifact or sha256_file(artifact) != manifest.sha256
            or hashlib.sha256(config_bytes).hexdigest() != manifest.config_sha256
            or config["repository"] != manifest.repository
            or config["identity"]["appId"].lower().startswith("com.nousresearch.")):
        raise ValueError("package or config binding differs")
    return DiagnosticRequest(artifact, work, out, manifest, config_path, config)


def command_output(command: list[str], *, env: dict[str, str], timeout: int = 120) -> bytes:
    # Never retain native stderr, command lines or exception payloads in a public log.
    return subprocess.run(command, env=env, check=True, capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=timeout).stdout


def validate_debian_metadata(metadata: bytes, installed: bytes, display_version: str) -> None:
    version = re.fullmatch(r"0\.0\.0-nightly\.([1-9][0-9]{0,17})", display_version)
    if version is None:
        raise ValueError("display version differs")
    # Debian's observed prerelease representation is distinct from the source/UI token.
    expected = f"hermesbitwardenpreview\t0.0.0~nightly.{version[1]}\tamd64".encode()
    if metadata != expected:
        raise ValueError("DEB metadata differs")
    if installed != expected + b"\tinstall ok installed":
        raise ValueError("installed metadata differs")


def installed_resources(request: DiagnosticRequest, env: dict[str, str]) -> Path:
    package = "hermesbitwardenpreview"
    metadata = command_output(["dpkg-deb", "-W", "--showformat=${Package}\t${Version}\t${Architecture}",
                               str(request.artifact)], env=env)
    installed = command_output(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}", package], env=env)
    validate_debian_metadata(metadata, installed, request.manifest.display_version)
    control = command_output(["dpkg-deb", "--ctrl-tarfile", str(request.artifact)], env=env)
    with tarfile.open(fileobj=io.BytesIO(control)) as archive:
        stream = archive.extractfile("./md5sums")
        if stream is None or stream.read() != Path(f"/var/lib/dpkg/info/{package}.md5sums").read_bytes():
            raise ValueError("installed package catalog differs")
    if command_output(["dpkg", "--verify", package], env=env, timeout=300).strip():
        raise ValueError("installed package files differ")
    paths = command_output(["dpkg-query", "-L", package], env=env).decode().splitlines()
    stamps = [Path(path) for path in paths if path.endswith("/resources/install-stamp.json")]
    if len(stamps) != 1 or not stamps[0].is_file():
        raise ValueError("installed layout ambiguous")
    return stamps[0].parent.resolve()


def isolated_environment(work: Path) -> dict[str, str]:
    home = work / "os-home"
    env = {key: os.environ[key] for key in ("PATH", "DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS")
           if key in os.environ}
    if not all(env.get(key) for key in ("PATH", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS")):
        raise ValueError("private desktop session required")
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_DATA_HOME=str(home / ".local/share"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_RUNTIME_DIR=str(work / "runtime"), TMPDIR=str(work / "tmp"), LANG="C.UTF-8",
               HERMES_DESKTOP_SKIP_QUIT_CONFIRM="1", HERMES_DISABLE_LAZY_INSTALLS="1", PYTHONUTF8="1")
    work.mkdir(parents=True, exist_ok=False, mode=0o700)
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"):
        Path(env[key]).mkdir(parents=True, exist_ok=True, mode=0o700)
    return env


def execute_diagnostic(request: DiagnosticRequest, node: str, harness_commit: str) -> None:
    env = isolated_environment(request.work)
    resources = installed_resources(request, env)
    manifest, config = request.manifest, request.config
    stamp_request = SimpleNamespace(platform="linux", format="deb", commit=manifest.source_commit,
                                    config=config, config_sha256=manifest.config_sha256)
    stamp = validate_install(resources, stamp_request, "x64")
    stamp_bytes = (resources / "install-stamp.json").read_bytes()
    if stamp["displayVersion"] != manifest.display_version:
        raise ValueError("installed version differs")
    exe = resources.parent / config["identity"]["displayName"]
    launcher = exe.with_name(exe.name + "-launcher")
    if any(not path.is_file() or not os.access(path, os.X_OK) for path in (exe, launcher)):
        raise ValueError("installed launcher missing")
    home = Path(env["HOME"])
    suffix = config["isolation"]["dataDirSuffix"]
    nonce = secrets.token_hex(32)
    proof_path = request.work / "live-proof.json"
    visual_path = request.work / "visual-proof.json"
    spec = {"platform": "linux", "arch": "x64", "commit": manifest.source_commit,
            "exe": str(exe), "launcher": str(launcher), "resources": str(resources),
            "payloadRoot": str(resources / "agent-payload"), "work": str(request.work),
            "osHome": str(home), "hermesHome": str(home / (".hermes" + suffix)),
            "userData": str(Path(env["XDG_CONFIG_HOME"]) / (config["identity"]["appNamePascal"] + suffix)),
            "nonce": nonce, "proof": str(proof_path), "visualProof": str(visual_path),
            "appName": config["identity"]["displayName"], "version": stamp["displayVersion"],
            "updateMechanism": stamp["updateMechanism"]}
    spec_path = request.work / "driver-spec.json"
    with spec_path.open("x", encoding="utf-8") as stream:
        json.dump(spec, stream)
    command_output([node, str(Path(__file__).with_name("ubuntu-diagnostic-driver.mjs")), str(spec_path)],
                   env=env, timeout=420)
    proof = json.loads(proof_path.read_bytes())
    visual = json.loads(visual_path.read_bytes())
    if (not isinstance(visual, dict) or set(visual) != {"visibleReady", "sandboxDisabled"}
            or visual["visibleReady"] is not True or visual["sandboxDisabled"] is not False):
        raise ValueError("visual or sandbox proof differs")
    if ((resources / "install-stamp.json").read_bytes() != stamp_bytes
            or validate_install(resources, stamp_request, "x64") != stamp
            or sha256_file(request.artifact) != manifest.sha256
            or sha256_file(request.config_path) != manifest.config_sha256):
        raise ValueError("installed identity or inputs changed")
    receipt_request = SimpleNamespace(commit=manifest.source_commit, platform="linux", artifact=request.artifact,
                                      config_sha256=manifest.config_sha256, config=config)
    checked = make_receipt(receipt_request, "x64", stamp, manifest.sha256, proof, nonce)
    receipt = {"schemaVersion": 1, "kind": "ubuntu-deb-diagnostic-verification",
               "label": "locally built DEB, native GitHub-hosted verification, NOT hosted build or release acceptance",
               "hostedBuild": False, "releaseAcceptance": False, "nativeGitHubHostedVerification": True,
               "sourceCommit": manifest.source_commit, "harnessCommit": harness_commit,
               "repository": manifest.repository, "artifact": manifest.artifact, "sha256": manifest.sha256,
               "configSha256": manifest.config_sha256, "displayVersion": manifest.display_version,
               "stagingTag": manifest.staging_tag, "platform": "linux", "architecture": "x86_64",
               "ubuntu": "22.04", **visual, "checks": checked["checks"]}
    request.out.parent.mkdir(parents=True, exist_ok=True)
    with request.out.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("artifact", "work", "out", "manifest"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    phase = "host-admission"
    try:
        admit_actions(dict(os.environ))
        if sys.platform != "linux" or native_arch() != "amd64" or process_arch() != "amd64":
            raise ValueError("native Linux x86_64 required")
        release = platform.freedesktop_os_release()
        if release.get("ID") != "ubuntu" or release.get("VERSION_ID") != "22.04" or os.geteuid() == 0:  # windows-footgun: ok -- Linux admitted above
            raise ValueError("nonroot Ubuntu 22.04 required")
        phase = "input-admission"
        root = Path(__file__).resolve().parents[2]
        request = admit_inputs(artifact=args.artifact, work=args.work, out=args.out,
                               manifest_path=args.manifest.absolute(), config_path=root / "scripts/fork_release/distribution.json")
        node = locate_command("node").command
        if not node:
            raise ValueError("managed Node required")
        minimal = {"PATH": os.environ["PATH"]}
        harness_commit = command_output(["git", "-C", str(root), "rev-parse", "HEAD"], env=minimal).decode().strip()
        if not re.fullmatch(r"[a-f0-9]{40}", harness_commit):
            raise ValueError("harness commit invalid")
        phase = "installed-app-verification"
        execute_diagnostic(request, node[0], harness_commit)
    except Exception as error:  # health: allow BLE001 -- CLI boundary must redact arbitrary native/third-party errors
        # No raw exception, process stderr, URL, argv or environment reaches CI logs.
        category = ("timeout" if isinstance(error, subprocess.TimeoutExpired) else
                    "process-exit" if isinstance(error, subprocess.CalledProcessError) else
                    "validation" if isinstance(error, ValueError) else
                    "filesystem" if isinstance(error, OSError) else "internal")
        lines = [frame.lineno for frame in traceback.extract_tb(error.__traceback__)
                 if Path(frame.filename).name == "ubuntu_diagnostic.py"]
        print(json.dumps({"diagnostic": "failed", "phase": phase, "category": category,
                          "sourceLines": lines}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
