"""Synthetic fixtures test admission only; they never constitute native smoke proof."""
from dataclasses import replace
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from typing import Any
import zipfile

import pytest

from hermes_platform.resolver.core import locate_command

from scripts.fork_release import smoke


@pytest.mark.parametrize("env,platform,arch", [
    ({}, "darwin", "arm64"),
    ({"GITHUB_ACTIONS": "True", "RUNNER_ENVIRONMENT": "github-hosted"}, "darwin", "arm64"),
    ({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}, "win32", "x64"),
    ({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, "win32", "arm64"),
    ({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, "linux", "x64"),
])
def test_refuses_non_ephemeral_or_wrong_native_target(env, platform, arch):
    with pytest.raises(ValueError, match="GitHub-hosted|native"):
        smoke.admit_runner(env, platform, arch)


def test_admits_only_native_release_targets():
    env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
    assert smoke.admit_runner(env, "darwin", "arm64") == ("darwin", "arm64")
    assert smoke.admit_runner(env, "win32", "x64") == ("win32", "x64")

@pytest.fixture
def synthetic_config(tmp_path):
    config = {"schemaVersion": 1, "type": "github-releases", "repository": "example/synthetic",
              "channel": "nightly", "requireSignatures": False,
              "identity": {"appId": "com.example.synthetic", "displayName": "Synthetic Preview",
                           "appNamePascal": "SyntheticPreview", "artifactNamePascal": "SyntheticPreview",
                           "windowsExecutableName": "synthetic-preview", "cliName": "synthetic-preview"},
              "isolation": {"dataDirSuffix": "-synthetic-preview"}}
    path = tmp_path / "synthetic.json"
    path.write_text(json.dumps(config))
    return path


def test_input_admission_preserves_exact_fingerprint_and_requires_fresh_paths(tmp_path, synthetic_config):
    artifact = tmp_path / "Synthetic.zip"
    artifact.write_bytes(b"synthetic-not-installable")
    args: dict[str, Any] = dict(artifact=artifact, distribution_config=synthetic_config, commit="a" * 40,
                work=tmp_path / "work", out=tmp_path / "receipt.json", platform="darwin")
    request = smoke.admit_inputs(**args)
    assert request.config_sha256 == hashlib.sha256(synthetic_config.read_bytes()).hexdigest()
    assert not args["work"].exists()
    args["work"].mkdir()
    with pytest.raises(ValueError, match="fresh"):
        smoke.admit_inputs(**args)


@pytest.mark.parametrize("field,value", [
    ("commit", "A" * 40), ("commit", "abc"), ("artifact", Path("relative.zip")),
    ("work", Path("relative")), ("out", Path("relative.json")),
])
def test_input_admission_rejects_malformed_values(tmp_path, synthetic_config, field, value):
    artifact = tmp_path / "Synthetic.zip"
    artifact.write_bytes(b"synthetic-not-installable")
    args: dict[str, Any] = dict(artifact=artifact, distribution_config=synthetic_config, commit="a" * 40,
                work=tmp_path / "work", out=tmp_path / "receipt.json", platform="darwin")
    args[field] = value
    with pytest.raises(ValueError):
        smoke.admit_inputs(**args)


def write_synthetic_stamp(resources, stamp):
    for destination in [resources / "install-stamp.json", resources / "agent-payload/hermes-agent/install-stamp.json"]:
        destination.write_text(json.dumps(stamp))


@pytest.fixture
def synthetic_install(tmp_path, synthetic_config):
    artifact = tmp_path / "Synthetic.zip"
    artifact.write_bytes(b"synthetic-not-installable")
    request = smoke.admit_inputs(artifact=artifact, distribution_config=synthetic_config,
        commit="a" * 40, work=tmp_path / "work", out=tmp_path / "receipt.json", platform="darwin")
    resources = tmp_path / "install/Synthetic Preview.app/Contents/Resources"
    payload = resources / "agent-payload"
    for name in ["hermes-agent/run_agent.py", "tools/python/bin/python3", "venv/site/dummy", "pm-runtime/dummy", "bin/synthetic-preview"]:
        file = payload / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("synthetic fixture, not executable")
    manifest = {"target": "darwin-arm64", "runtime": {"storePython": "tools/python/bin/python3",
                "repoDir": "hermes-agent", "sitePackages": "venv/site", "toolsDir": "tools",
                "commands": {"hermes": "bin/synthetic-preview"}}}
    (payload / "manifest.json").write_text(json.dumps(manifest))
    stamp = {"payload": "bundled", "commit": request.commit, "platform": "darwin", "arch": "arm64",
             "displayVersion": "1.2.3-nightly.1", "tag": "v1.2.3-nightly.1", "source": "build",
             "updateMechanism": "external", "runtime": manifest["runtime"], "bundleEnv": {"HERMES_HOME": None, "HERMES_SHARED_AUTH_DIR": None,
             "HERMES_DESKTOP_USER_DATA_DIR": None, "HERMES_DATA_DIR_SUFFIX": "-synthetic-preview"},
             "releaseDistribution": {"config": request.config, "configSha256": request.config_sha256,
                                     "format": "zip", "signingStatus": "unsigned-manual-preview"}}
    write_synthetic_stamp(resources, stamp)
    return request, resources, stamp


def test_synthetic_installed_identity_and_payload(synthetic_install):
    request, resources, stamp = synthetic_install
    assert smoke.validate_install(resources, request, "arm64") == stamp


@pytest.mark.parametrize("field,value", [("commit", "b" * 40), ("payload", "light"),
    ("updateMechanism", "electron-updater"), ("tag", "v9.9.9-nightly.1"),
    ("bundleEnv", {"HERMES_HOME": "/real-profile"})])
def test_synthetic_identity_rejects_mismatch(synthetic_install, field, value):
    request, resources, stamp = synthetic_install
    stamp[field] = value
    write_synthetic_stamp(resources, stamp)
    with pytest.raises(ValueError):
        smoke.validate_install(resources, request, "arm64")


def test_synthetic_payload_refuses_missing_or_escaping_runtime(synthetic_install):
    request, resources, _ = synthetic_install
    manifest_path = resources / "agent-payload/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["runtime"]["storePython"] = "../../outside"
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="payload"):
        smoke.validate_install(resources, request, "arm64")

def test_child_environment_isolates_os_paths_and_drops_credentials(tmp_path):
    env = smoke.child_environment({"PATH": "tools", "OPENAI_API_KEY": "never-forward",
        "BW_SESSION": "never-forward", "HERMES_HOME": "real-profile", "NODE_OPTIONS": "--require=bad",
        "APPDATA": "real-appdata", "SystemRoot": "C:\\Windows"}, tmp_path)
    assert env["HOME"] == env["USERPROFILE"] == str(tmp_path / "os-home")
    assert env["CFFIXED_USER_HOME"] == env["HOME"]
    for key in ["APPDATA", "LOCALAPPDATA", "HERMES_HOME", "HERMES_DESKTOP_USER_DATA_DIR", "TMPDIR"]:
        assert Path(env[key]).is_relative_to(tmp_path)
    assert not any(key in env for key in ["OPENAI_API_KEY", "BW_SESSION", "NODE_OPTIONS"])
    assert env["SystemRoot"] == "C:\\Windows"


def test_nsis_command_has_unquoted_absolute_destination_last():
    command = smoke.nsis_command(r"C:\downloads\Preview Setup.exe", r"C:\smoke root\install")
    assert command == '\"C:\\downloads\\Preview Setup.exe\" /S /D=C:\\smoke root\\install'


def test_cli_refuses_developer_host_without_creating_receipt(tmp_path, synthetic_config):
    artifact = tmp_path / "Synthetic.zip"
    artifact.write_bytes(b"synthetic-not-installable")
    env = dict(os.environ)
    env.pop("GITHUB_ACTIONS", None)
    out = tmp_path / "receipt.json"
    result = subprocess.run([sys.executable, "-m", "scripts.fork_release.smoke", "--artifact", str(artifact),
        "--distribution-config", str(synthetic_config), "--commit", "a" * 40,
        "--work", str(tmp_path / "work"), "--out", str(out)], env=env, capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode != 0
    assert "GitHub-hosted" in result.stderr
    assert not out.exists()
    assert not (tmp_path / "work").exists()

def test_driver_rejects_synthetic_wrong_runtime_and_nonempty_metadata(tmp_path):
    driver = Path("scripts/fork_release/smoke-driver.mjs").resolve().as_uri()
    script = f"""
      const {{ validateLiveIdentity, validateFeatureMetadata }} = await import({json.dumps(driver)});
      let failures = 0;
      for (const invoke of [
        () => validateLiveIdentity({{platform:'darwin', arch:'arm64', commit:'b'.repeat(40)}}, {{commit:'a'.repeat(40)}}),
        () => validateFeatureMetadata({{identity:'existing-profile',items:[],organizations:[],collections:[],selection:null}}),
        () => validateFeatureMetadata({{identity:null,items:[{{secret:'not-a-live-secret'}}],organizations:[],collections:[],selection:null}}),
      ]) {{ try {{ invoke(); }} catch {{ failures++; }} }}
      if (failures !== 3) process.exit(2);
      validateFeatureMetadata({{identity:null,items:[],organizations:[],collections:[],selection:null}});
    """
    result = subprocess.run([*locate_command("node").command, "--input-type=module", "-e", script],
                            text=True, capture_output=True, check=False, timeout=30)
    assert result.returncode == 0, result.stderr

@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_driver_validates_synthetic_paths_without_claiming_live_proof(tmp_path, platform):
    work = tmp_path / "work"
    work.mkdir()
    profile_parent = tmp_path / "native-profile" if platform == "win32" else work
    expected = {key: str(profile_parent / key) for key in ["hermesHome", "osHome", "userData"]}
    expected.update(exe=str(work / "installed-exe"), resources=str(work / "resources"))
    for directory in expected.values():
        Path(directory).mkdir(parents=True)
    expected.update(platform=platform, arch="x64" if platform == "win32" else "arm64", commit="a" * 40,
                    work=str(work), appName="Synthetic Preview", version="1.2.3-nightly.1", updateMechanism="external")
    live = dict(expected, executable=expected["exe"], hermesRoot=str(Path(expected["hermesHome"]) / "hermes-agent"),
                home=expected["osHome"], payload="bundled")
    driver = Path("scripts/fork_release/smoke-driver.mjs").resolve().as_uri()
    script = f"""
      const {{validateLiveIdentity}} = await import({json.dumps(driver)});
      const expected = {json.dumps(expected)}, live = {json.dumps(live)};
      validateLiveIdentity(live, expected);
      let refused = 0;
      for (const key of ['commit','arch','platform','hermesHome','home','resources','executable','hermesRoot','appName','version','payload','updateMechanism']) {{
        try {{ validateLiveIdentity({{...live,[key]:'different'}},expected); }} catch {{ refused++; }}
      }}
      if (refused !== 12) process.exit(2);
      let wrongDataRejected = false;
      try {{ validateLiveIdentity({{...live,userData:expected.osHome}},expected); }} catch {{ wrongDataRejected = true; }}
      if (!wrongDataRejected) process.exit(3);
    """
    result = subprocess.run([*locate_command("node").command, "--input-type=module", "-e", script],
                            capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode == 0, result.stderr


def test_driver_cli_refuses_developer_host(tmp_path):
    env = dict(os.environ)
    env.pop("GITHUB_ACTIONS", None)
    result = subprocess.run([*locate_command("node").command, "scripts/fork_release/smoke-driver.mjs", str(tmp_path / "absent-spec.json")],
                            env=env, capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode != 0
    assert "GitHub-hosted" in result.stderr

def test_discover_synthetic_mac_layout_and_reject_symlink_escape(tmp_path, synthetic_config):
    install = tmp_path / "install"
    app = install / "Synthetic Preview.app"
    resources = app / "Contents/Resources"
    resources.mkdir(parents=True)
    exe = app / "Contents/MacOS/Synthetic Preview"
    exe.parent.mkdir()
    exe.write_bytes(b"synthetic-not-executable")
    (resources / "install-stamp.json").write_text("{}")
    info = {"CFBundleIdentifier": "com.example.synthetic", "CFBundleExecutable": "Synthetic Preview",
            "CFBundleName": "Synthetic Preview", "CFBundleDisplayName": "Synthetic Preview"}
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    config = json.loads(synthetic_config.read_text())
    assert smoke.discover_install(install, config, "darwin") == (exe.resolve(), resources.resolve())
    exe.unlink()
    outside = tmp_path / "outside"
    outside.write_bytes(b"synthetic")
    exe.symlink_to(outside)
    with pytest.raises(ValueError, match="escaping|outside"):
        smoke.discover_install(install, config, "darwin")


def test_no_receipt_from_static_install_or_partial_driver_proof(synthetic_install):
    request, _, stamp = synthetic_install
    with pytest.raises(ValueError, match="live driver"):
        smoke.make_receipt(request, "arm64", stamp, "c" * 64, {"checks": {"installed": True}}, "run-nonce")

@pytest.mark.parametrize("name", ["../escape", "/absolute", r"C:\escape", r"..\escape"])
def test_zip_admission_refuses_escaping_members(tmp_path, name):
    package = tmp_path / "synthetic.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr(name, "synthetic fixture")
    with pytest.raises(ValueError, match="ZIP"):
        smoke.admit_zip(package)


def test_zip_admission_allows_ordinary_synthetic_package(tmp_path):
    package = tmp_path / "synthetic.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("Preview.app/Contents/Resources/install-stamp.json", "{}")
    smoke.admit_zip(package)


def test_synthetic_receipt_contract_requires_exact_driver_checks(synthetic_install):
    request, _, stamp = synthetic_install
    # This exercises the wire serializer, not an installed app or live proof.
    checks = dict.fromkeys(["installed", "backendReady", "uiReady", "installedIdentity", "isolatedProfile", "freshForkProfile",
                           "backendOrigin", "featureMetadataRPC", "gracefulClose"], True)
    proof = {"nonce": "synthetic-nonce", "commit": request.commit, "checks": checks}
    receipt = smoke.make_receipt(request, "arm64", stamp, "c" * 64, proof, "synthetic-nonce")
    assert receipt["configSHA256"] == request.config_sha256
    assert receipt["artifactSHA256"] == "c" * 64
    assert receipt["repository"] == request.config["repository"]
    assert receipt["version"] == stamp["displayVersion"]
    assert receipt["tag"] == stamp["tag"]
    checks["backendReady"] = False
    with pytest.raises(ValueError, match="live driver"):
        smoke.make_receipt(request, "arm64", stamp, "c" * 64, proof, "synthetic-nonce")

def test_windows_portable_always_requires_manual_mechanism(synthetic_install):
    request, resources, stamp = synthetic_install
    config = dict(request.config, requireSignatures=True)
    request = replace(request, platform="win32", config=config)
    stamp["releaseDistribution"].update(config=config, signingStatus="required")
    manifest_path = resources / "agent-payload/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["target"] = "win32-x64"
    manifest_path.write_text(json.dumps(manifest))
    stamp["updateMechanism"] = "external"
    write_synthetic_stamp(resources, stamp)
    assert smoke.validate_install(resources, request, "x64")["updateMechanism"] == "external"
    stamp["updateMechanism"] = "electron-updater"
    write_synthetic_stamp(resources, stamp)
    with pytest.raises(ValueError, match="mechanism"):
        smoke.validate_install(resources, request, "x64")


def test_zip_admission_refuses_escaping_symlink(tmp_path):
    package = tmp_path / "synthetic.zip"
    entry = zipfile.ZipInfo("Preview.app/Contents/link")
    entry.create_system = 3
    entry.external_attr = 0o120777 << 16
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr(entry, "../../../escape")
    with pytest.raises(ValueError, match="ZIP"):
        smoke.admit_zip(package)

@pytest.mark.parametrize("stderr,phase", [
    (None, "before-script"),
    (b"[known-folders] script-started\r\n[known-folders] home\r\n", "home"),
    ("[known-folders] complete\n", "complete"),
    ("[known-folders] json\n[known-folders] untrusted-value\ncredential=never-report", "json"),
])
def test_known_folder_timeout_diagnostic_reports_only_allowlisted_phase(stderr, phase):
    error = subprocess.TimeoutExpired(["synthetic-probe"], 30, stderr=stderr)
    message = smoke.windows_folder_probe_failure(error)
    assert message == f"native Windows known-folder preflight timed out after 30s; last phase: {phase}"
    assert "credential" not in message and "untrusted-value" not in message


def test_known_folder_failure_diagnostic_reports_exit_without_raw_stderr():
    error = subprocess.CalledProcessError(7, ["synthetic-probe"], stderr="sensitive diagnostic")
    assert smoke.windows_folder_probe_failure(error) == (
        "native Windows known-folder preflight exited with code 7; last phase: before-script"
    )


@pytest.mark.platforms("windows")
def test_windows_known_folder_json_round_trips_without_module_autoload():
    """Exercise the production serializer on synthetic strings, not native folder proof."""
    expected = {
        "home": 'C:\\Users\\"quoted"\\' + "".join(chr(code) for code in range(32)),
        "localAppData": "C:\\Users\\é漢字😀\\Local\u2028\u2029",
        "appData": "\\\\server\\share\\O'Brien\\",
    }
    fields = "\n".join(
        f"{key} = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base64.b64encode(value.encode('utf-8')).decode('ascii')}'))"
        for key, value in expected.items()
    )
    path = str(Path(smoke.__file__).with_name("smoke-known-folders.ps1")).replace("'", "''")
    script = f"""
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
Remove-Module Microsoft.PowerShell.Utility -ErrorAction SilentlyContinue
$null = . '{path}'
ConvertTo-KnownFolderJson @{{
{fields}
}}
"""
    # Same minimal runtime environment as the real probe; no profile/temp workaround.
    keep = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE"}
    env = {key: value for key, value in os.environ.items() if key.upper() in keep}
    result = subprocess.run([
        *locate_command("powershell.exe").command, "-NoProfile", "-NonInteractive", "-EncodedCommand",
        base64.b64encode(script.encode("utf-16-le")).decode("ascii"),
    ], env=env, check=True, capture_output=True, encoding="utf-8-sig", timeout=30)
    assert json.loads(result.stdout) == expected
    assert "[known-folders] complete" in result.stderr


@pytest.mark.platforms("windows")
def test_windows_native_known_folders_and_fork_defaults(tmp_path, synthetic_config):
    """Native known-folder/child proof only; never installs or creates a fork profile."""
    folders = smoke.read_windows_folders()
    assert all(root.is_absolute() and root.is_dir() for root in (folders.home, folders.local_app_data, folders.app_data))
    config = json.loads(synthetic_config.read_text())
    hermes, user_data = smoke.sandbox_paths(tmp_path, "win32", config, native_folders=folders)
    assert hermes == folders.local_app_data / "hermes-synthetic-preview"
    assert user_data == folders.app_data / "SyntheticPreview-synthetic-preview"
    assert hermes not in {folders.local_app_data / "hermes", folders.home / ".hermes"}
    assert user_data != folders.app_data / "Hermes"
    env = smoke.child_environment(dict(os.environ), tmp_path, native_folders=folders)
    result = subprocess.run([sys.executable, "-I", "-c",
        "import json,os; from pathlib import Path; print(json.dumps([str(Path.home()),os.environ['APPDATA']]))"],
        env=env, capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(result.stdout) == [str(folders.home), str(folders.app_data)]


def test_predicts_baked_default_paths_not_ambient_hermes_home(tmp_path, synthetic_config):
    config = json.loads(synthetic_config.read_text())
    mac = smoke.sandbox_paths(tmp_path, "darwin", config)
    with pytest.raises(ValueError, match="native known-folder"):
        smoke.sandbox_paths(tmp_path, "win32", config)
    assert mac == (tmp_path / "os-home/.hermes-synthetic-preview",
                   tmp_path / "os-home/Library/Application Support/SyntheticPreview-synthetic-preview")

def test_synthetic_payload_requires_matching_cli_stamp_and_launcher(synthetic_install):
    request, resources, stamp = synthetic_install
    inner = resources / "agent-payload/hermes-agent/install-stamp.json"
    inner.write_text(json.dumps(dict(stamp, commit="b" * 40)))
    with pytest.raises(ValueError, match="payload"):
        smoke.validate_install(resources, request, "arm64")
    write_synthetic_stamp(resources, stamp)
    (resources / "agent-payload/bin/synthetic-preview").unlink()
    with pytest.raises(ValueError, match="payload"):
        smoke.validate_install(resources, request, "arm64")


def test_windows_native_known_folders_are_not_redirected_to_work(tmp_path, synthetic_config):
    """Synthetic native-known-folder inputs; no host impersonation or live receipt."""
    native = tmp_path / "native-profile"
    folders = smoke.NativeFolders(native, native / "Local", native / "Roaming")
    work = tmp_path / "work"
    config = json.loads(synthetic_config.read_text())
    hermes, user_data = smoke.sandbox_paths(work, "win32", config, native_folders=folders)
    assert hermes == folders.local_app_data / "hermes-synthetic-preview"
    assert user_data == folders.app_data / "SyntheticPreview-synthetic-preview"
    assert not hermes.is_relative_to(work)
    assert not user_data.is_relative_to(work)
    smoke.require_fresh_profile(hermes, user_data)
    env = smoke.child_environment({"OPENAI_API_KEY": "never-forward", "BW_SESSION": "never-forward"},
                                  work, native_folders=folders)
    assert env["HOME"] == env["USERPROFILE"] == str(native)
    assert env["APPDATA"] == str(folders.app_data)
    assert env["LOCALAPPDATA"] == str(folders.local_app_data)
    assert "CFFIXED_USER_HOME" not in env
    assert "OPENAI_API_KEY" not in env and "BW_SESSION" not in env
    assert Path(env["TMPDIR"]).is_relative_to(work)


@pytest.mark.parametrize("existing", ["hermes", "user-data"])
def test_native_fork_profile_must_be_absent_without_deletion(tmp_path, existing):
    hermes, user_data = tmp_path / "hermes-fork", tmp_path / "Fork-user-data"
    target = hermes if existing == "hermes" else user_data
    target.mkdir()
    marker = target / "do-not-delete"
    marker.write_text("synthetic preexisting profile")
    with pytest.raises(ValueError, match="fresh VM per format"):
        smoke.require_fresh_profile(hermes, user_data)
    assert marker.read_text() == "synthetic preexisting profile"


def test_native_fork_paths_reject_official_identity(tmp_path, synthetic_config):
    config = json.loads(synthetic_config.read_text())
    config["identity"]["appId"] = "com.nousresearch.hermes"
    folders = smoke.NativeFolders(tmp_path / "user", tmp_path / "local", tmp_path / "roaming")
    with pytest.raises(ValueError, match="official"):
        smoke.sandbox_paths(tmp_path / "work", "win32", config, native_folders=folders)

def test_native_preflight_model_rejects_missing_or_relative_known_folders(tmp_path):
    native = {key: str(tmp_path) for key in ["home", "localAppData", "appData"]}
    assert smoke.parse_native_folders(native).home == tmp_path.resolve()
    for malformed in [dict(native, home="relative"), {"home": str(tmp_path)}]:
        with pytest.raises(ValueError, match="known-folder"):
            smoke.parse_native_folders(malformed)

def test_driver_prepares_only_absent_synthetic_fork_profiles(tmp_path):
    driver = Path("scripts/fork_release/smoke-driver.mjs").resolve().as_uri()
    spec = {"hermesHome": str(tmp_path / "native/Local/hermes-synthetic"),
            "userData": str(tmp_path / "native/Roaming/Synthetic-synthetic")}
    script = f"""
      const {{prepareFreshProfile}} = await import({json.dumps(driver)});
      const spec = {json.dumps(spec)};
      prepareFreshProfile(spec);
      let refused = false;
      try {{ prepareFreshProfile(spec); }} catch {{ refused = true; }}
      if (!refused) process.exit(2);
    """
    result = subprocess.run([*locate_command("node").command, "--input-type=module", "-e", script],
                            capture_output=True, text=True, check=False, timeout=30)
    assert result.returncode == 0, result.stderr
    assert Path(spec["hermesHome"]).is_dir()
    assert json.loads((Path(spec["userData"]) / "connection.json").read_text()) == {"mode": "local"}


def test_native_command_diagnostics_stay_in_run_work(tmp_path):
    smoke.run_native([sys.executable, "-I", "-c", "print('synthetic subprocess diagnostic')"],
                     smoke.child_environment(dict(os.environ), tmp_path), tmp_path)
    assert "synthetic subprocess diagnostic" in (tmp_path / "native-smoke.log").read_text()
