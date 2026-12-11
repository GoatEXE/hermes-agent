"""Fork-only native package rehearsal; never run on a developer desktop."""
from __future__ import annotations


from dataclasses import dataclass
import argparse
import os
from pathlib import PureWindowsPath
import sys
import plistlib
import zipfile
import subprocess
import secrets
import posixpath
import stat
import hashlib
import json
from pathlib import Path
import re
import time
import shutil

from scripts.bundles.distribution import bundle_environment, validate_config
from hermes_platform.resolver.core import locate_command
from pm.lock import Facts, Lockfile


def admit_actions(env: dict[str, str]) -> None:
    if env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise ValueError("native smoke requires an ephemeral GitHub-hosted Actions runner")


def admit_runner(env: dict[str, str], platform: str, arch: str) -> tuple[str, str]:
    admit_actions(env)
    if (platform, arch) not in {("win32", "x64"), ("darwin", "arm64")}:
        raise ValueError("native smoke supports only Windows x64 and Mac arm64")
    return platform, arch

@dataclass(frozen=True)
class SmokeRequest:
    artifact: Path
    config_path: Path
    config: dict
    config_sha256: str
    commit: str
    work: Path
    out: Path
    platform: str
    format: str


def admit_inputs(*, artifact: Path, distribution_config: Path, commit: str,
                 work: Path, out: Path, platform: str) -> SmokeRequest:
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("expected exact lowercase 40-character commit SHA")
    if not all(p.is_absolute() for p in (artifact, distribution_config, work, out)):
        raise ValueError("artifact, distribution config, work and out must be absolute paths")
    if not artifact.is_file() or artifact.is_symlink():
        raise ValueError("artifact must be a regular package file")
    if work.exists() or work.is_symlink() or out.exists() or out.is_symlink():
        raise ValueError("work and receipt must be fresh paths")
    artifact, distribution_config, work, out = (p.resolve() for p in (artifact, distribution_config, work, out))
    if artifact.is_relative_to(work) or distribution_config.is_relative_to(work) or out in (artifact, distribution_config):
        raise ValueError("input and output paths overlap")
    suffix = artifact.suffix.lower()
    formats = {"win32": {".exe": "nsis", ".zip": "zip"}, "darwin": {".dmg": "dmg", ".zip": "zip"}}
    if suffix not in formats.get(platform, {}):
        raise ValueError("package extension does not match native platform")
    body = distribution_config.read_bytes()
    config = validate_config(json.loads(body))
    return SmokeRequest(artifact, distribution_config, config, hashlib.sha256(body).hexdigest(),
                        commit, work, out, platform, formats[platform][suffix])

def payload_member(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not relative or Path(relative).is_absolute() or not path.is_relative_to(root.resolve()) or not path.exists():
        raise ValueError(f"missing or escaping payload member: {relative}")
    return path


def validate_install(resources: Path, request: SmokeRequest, arch: str) -> dict:
    stamp = json.loads((resources / "install-stamp.json").read_text(encoding="utf-8-sig"))
    distribution = stamp.get("releaseDistribution", {})
    expected_distribution = {"config": request.config, "configSha256": request.config_sha256,
                             "format": request.format, "signingStatus": "required" if request.config["requireSignatures"]
                             else "unsigned-manual-preview"}
    portable = request.platform == "win32" and request.format == "zip"
    expected = {"payload": "bundled", "commit": request.commit, "source": "build",
                "updateMechanism": "electron-updater" if request.config["requireSignatures"] and not portable else "external"}
    if distribution != expected_distribution or any(stamp.get(k) != v for k, v in expected.items()):
        raise ValueError("installed stamp commit, full payload, distribution identity or update mechanism differs")
    version = stamp.get("displayVersion", "")
    channel = re.escape(request.config["channel"])
    if (not re.fullmatch(rf"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-{channel}\.[1-9]\d*", version)
            or stamp.get("tag") != "v" + version):
        raise ValueError("installed stamp version/tag differs from distribution channel")
    if stamp.get("bundleEnv") != bundle_environment(request.config):
        raise ValueError("unsafe or missing baked home defaults")
    root = resources / "agent-payload"
    manifest = json.loads(payload_member(root, "manifest.json").read_text(encoding="utf-8-sig"))
    target = request.platform + "-" + arch
    if manifest.get("target") != target:
        raise ValueError("payload native target differs")
    runtime = manifest.get("runtime", {})
    if stamp.get("runtime") != runtime:
        raise ValueError("payload runtime differs from installed desktop stamp")
    for key in ("storePython", "repoDir", "sitePackages", "toolsDir"):
        payload_member(root, runtime.get(key, ""))
    cli_stamp = payload_member(root, runtime["repoDir"] + "/install-stamp.json")
    if json.loads(cli_stamp.read_text(encoding="utf-8-sig")) != stamp:
        raise ValueError("payload CLI stamp differs from desktop identity")
    payload_member(root, runtime.get("commands", {}).get("hermes", ""))
    payload_member(root, "hermes-agent/run_agent.py")
    payload_member(root, "pm-runtime")
    return stamp


@dataclass(frozen=True)
class NativeFolders:
    home: Path
    local_app_data: Path
    app_data: Path




def parse_native_folders(raw: dict) -> NativeFolders:
    if not isinstance(raw, dict) or set(raw) != {"home", "localAppData", "appData"}:
        raise ValueError("native known-folder preflight returned invalid fields")
    paths = []
    for key in ("home", "localAppData", "appData"):
        value = raw[key]
        if not isinstance(value, str) or not Path(value).is_absolute() or not Path(value).is_dir():
            raise ValueError("native known-folder preflight requires existing absolute directories")
        paths.append(Path(value).resolve())
    return NativeFolders(*paths)


def windows_folder_probe_failure(error: subprocess.TimeoutExpired | subprocess.CalledProcessError) -> str:
    # TimeoutExpired.stderr can be bytes even when subprocess.run requests text.
    stderr = error.stderr or ""
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    phases = {"script-started", "encoding", "home", "local-app-data", "app-data", "json", "complete"}
    phase = "before-script"
    for line in stderr.splitlines():
        if line.startswith("[known-folders] ") and line[16:] in phases:
            phase = line[16:]
    detail = (f"timed out after {error.timeout}s" if isinstance(error, subprocess.TimeoutExpired)
              else f"exited with code {error.returncode}")
    return f"native Windows known-folder preflight {detail}; last phase: {phase}"


def read_windows_folders() -> NativeFolders:
    from hermes_platform.resolver.core import locate_command
    command = locate_command("powershell.exe").command
    if not command:
        raise ValueError("native Windows known-folder preflight requires powershell.exe")
    keep = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE"}
    env = {key: value for key, value in os.environ.items() if key.upper() in keep}
    try:
        result = subprocess.run([*command, "-NoProfile", "-NonInteractive", "-File",
                                 str(Path(__file__).with_name("smoke-known-folders.ps1"))],
                                env=env, check=True, capture_output=True, encoding="utf-8-sig", timeout=30)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
        raise ValueError(windows_folder_probe_failure(error)) from None
    return parse_native_folders(json.loads(result.stdout))


def child_environment(inherited: dict[str, str], work: Path, *,
                      native_folders: NativeFolders | None = None) -> dict[str, str]:
    # Allowlist only the host infrastructure needed to start native children.
    keep = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE",
            "PSMODULEPATH", "DISPLAY", "LANG", "LC_ALL", "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"}
    env = {key: value for key, value in inherited.items() if key.upper() in keep}
    home = work / "os-home"
    env.update(HOME=str(home), USERPROFILE=str(home), CFFIXED_USER_HOME=str(home),
               APPDATA=str(home / "AppData/Roaming"), LOCALAPPDATA=str(home / "AppData/Local"),
               HERMES_HOME=str(work / "hermes-home"), HERMES_DESKTOP_USER_DATA_DIR=str(work / "user-data"),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
               XDG_CACHE_HOME=str(home / ".cache"), TMPDIR=str(work / "tmp"),
               TEMP=str(work / "tmp"), TMP=str(work / "tmp"),
               HERMES_DESKTOP_SKIP_QUIT_CONFIRM="1", HERMES_DISABLE_LAZY_INSTALLS="1")
    if native_folders is not None:
        env.update(HOME=str(native_folders.home), USERPROFILE=str(native_folders.home),
                   APPDATA=str(native_folders.app_data), LOCALAPPDATA=str(native_folders.local_app_data))
        env.pop("CFFIXED_USER_HOME")
        home = native_folders.home
    windows_home = PureWindowsPath(str(home))
    env.update(HOMEDRIVE=windows_home.drive, HOMEPATH=str(windows_home)[len(windows_home.drive):])
    return env


def module_path_diagnostic(env: dict[str, str]) -> dict:
    entries = {key: value for key, value in env.items() if key.upper() == "PSMODULEPATH"}
    casing = "absent" if not entries else "multiple" if len(entries) > 1 else {
        "PSModulePath": "canonical", "PSMODULEPATH": "uppercase", "psmodulepath": "lowercase",
    }.get(next(iter(entries)), "other")
    return {"casing": casing, "PRESENT": bool(entries), "NONEMPTY": any(entries.values())}


def record_environment_diagnostics(inherited: dict[str, str], child: dict[str, str], *, stream=None) -> None:
    # Compare privately: neither values, hashes nor arbitrary key spellings leave this boundary.
    before = {key: value for key, value in inherited.items() if key.upper() == "PSMODULEPATH"}
    after = {key: value for key, value in child.items() if key.upper() == "PSMODULEPATH"}
    print(json.dumps({"environmentPhase": "python-incoming", **module_path_diagnostic(inherited)}),
          file=stream, flush=True)
    print(json.dumps({"environmentPhase": "python-child", **module_path_diagnostic(child),
                      "SAME_KEYS": before.keys() == after.keys(),
                      "SAME_VALUES": sorted(before.values()) == sorted(after.values())}), file=stream, flush=True)


def observer_environment(child: dict[str, str], inherited: dict[str, str], mode: str) -> dict[str, str]:
    if mode == "inherited":
        return child
    if mode not in {"minimal", "restored-module-path"}:
        raise ValueError("Unexpected observer environment mode")
    env = {key: value for key, value in child.items() if key.upper() != "PSMODULEPATH"}
    if mode == "restored-module-path":
        module_path = next((value for key, value in inherited.items() if key.upper() == "PSMODULEPATH"), None)
        if not module_path:
            raise ValueError("Requested inherited PowerShell module path is unavailable")
        env["PSModulePath"] = module_path
    return env


def nsis_command(artifact: str, destination: str) -> str:
    if not all(PureWindowsPath(p).is_absolute() and not any(c in p for c in '\r\n"')
               for p in (artifact, destination)):
        raise ValueError("NSIS requires absolute paths without quotes or newlines")
    # NSIS /D consumes the remaining command line, without quote removal.
    return f'"{artifact}" /S /D={destination}'



def discover_install(install: Path, config: dict, platform: str) -> tuple[Path, Path]:
    identity = config["identity"]
    if platform == "darwin":
        apps = list(install.glob("*.app"))
        if len(apps) != 1 or apps[0].is_symlink():
            raise ValueError("expected exactly one installed application directory")
        app = apps[0]
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        expected = {"CFBundleIdentifier": identity["appId"], "CFBundleExecutable": identity["displayName"],
                    "CFBundleName": identity["displayName"], "CFBundleDisplayName": identity["displayName"]}
        if any(info.get(key) != value for key, value in expected.items()):
            raise ValueError("installed mac application identity differs")
        exe = app / "Contents/MacOS" / info["CFBundleExecutable"]
        resources = app / "Contents/Resources"
    else:
        stamps = list(install.rglob("resources/install-stamp.json"))
        if len(stamps) != 1:
            raise ValueError("expected exactly one installed resources stamp")
        resources = stamps[0].parent
        exe = resources.parent / (identity["windowsExecutableName"] + ".exe")
    for candidate in (exe, resources, resources / "install-stamp.json"):
        if not candidate.exists() or not candidate.resolve().is_relative_to(install.resolve()):
            raise ValueError("missing or escaping installed executable/resources")
    return exe.resolve(), resources.resolve()


def validate_macos_signature(app: Path, app_id: str) -> None:
    """Ad-hoc previews still require an intact resource seal and the fork identity."""
    seal = app / "Contents/_CodeSignature/CodeResources"
    if (not seal.is_file() or seal.is_symlink()
            or not seal.resolve().is_relative_to(app.resolve())):
        raise ValueError("installed mac application signature resource seal is missing")
    command = locate_command("codesign").command
    if not command:
        raise ValueError("mac application signature verification requires codesign")
    verified = subprocess.run([*command, "--verify", "--deep", "--strict", str(app)],
                              capture_output=True, timeout=120, check=False)
    if verified.returncode:
        raise ValueError("installed mac application signature verification failed")
    details = subprocess.run([*command, "--display", "--verbose=4", str(app)],
                             capture_output=True, text=True, timeout=30, check=False)
    if details.returncode or f"Identifier={app_id}" not in details.stderr.splitlines():
        raise ValueError("installed mac application signing identity differs")


def validate_bundled_bitwarden(resources: Path, stamp: dict, work: Path, env: dict[str, str]) -> None:
    """Probe the final packaged executable, not a system CLI or a user's account."""
    try:
        root = resources / "agent-payload"
        runtime = stamp["runtime"]
        tools = payload_member(root, runtime["toolsDir"])
        code = payload_member(root, runtime["repoDir"])
        lock = Lockfile(code / "pm/lock.json")
        fact = Facts(tools / "facts.json").get("bw")
        version = lock.version("bw")
        target = f'{stamp["platform"]}-{stamp["arch"]}'
        artifacts = [entry["sha256"] for entry in lock.artifacts("bw", target)]
        if not version or not artifacts or not fact or fact.get("version") != version or fact.get("artifacts") != artifacts:
            raise ValueError("Bitwarden CLI pin differs")
        name = "bw.exe" if stamp["platform"] == "win32" else "bw"
        binary = payload_member(root, f'{runtime["toolsDir"]}/{fact["entry"]}/{name}')
        home = work / "bitwarden-probe"
        home.mkdir(exist_ok=True)
        keep = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL"}
        child = {key: value for key, value in env.items() if key.upper() in keep}
        child.update(dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME",
                                    "CFFIXED_USER_HOME", "BITWARDENCLI_APPDATA_DIR", "TMPDIR", "TMP", "TEMP"), str(home)))
        result = subprocess.run([str(binary), "--version"], env=child, cwd=home,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        if result.returncode or result.stdout.strip() != version:
            raise ValueError("Bitwarden CLI version probe failed")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise ValueError("Bundled Bitwarden CLI verification failed") from None


def make_receipt(request: SmokeRequest, arch: str, stamp: dict, artifact_sha256: str,
                 proof: dict, nonce: str) -> dict:
    required = {"installed", "backendReady", "uiReady", "installedIdentity", "isolatedProfile", "freshForkProfile",
                "backendOrigin", "featureMetadataRPC", "gracefulClose"}
    checks = proof.get("checks", {})
    if (proof.get("nonce") != nonce or proof.get("commit") != request.commit
            or set(checks) != required or any(value is not True for value in checks.values())):
        raise ValueError("missing or incomplete live driver proof; no smoke receipt emitted")
    return {"schemaVersion": 1, "platform": request.platform, "arch": arch, "commit": request.commit,
            "artifactName": request.artifact.name, "artifactSHA256": artifact_sha256,
            "configSHA256": request.config_sha256, "repository": request.config["repository"],
            "version": stamp["displayVersion"], "tag": stamp["tag"], "checks": checks}



def admit_zip(artifact: Path) -> None:
    with zipfile.ZipFile(artifact) as archive:
        for entry in archive.infolist():
            name = entry.filename.replace("\\", "/")
            if (name.startswith("/") or PureWindowsPath(name).drive or ".." in name.split("/")
                    or "\x00" in name):
                raise ValueError("ZIP member escapes installation directory")
            if stat.S_ISLNK(entry.external_attr >> 16):
                target = archive.read(entry).decode("utf-8").replace("\\", "/")
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
                if (target.startswith("/") or PureWindowsPath(target).drive or resolved == ".."
                        or resolved.startswith("../")):
                    raise ValueError("ZIP symlink escapes installation directory")


def run_native(command: list[str] | str, env: dict[str, str], work: Path, *, timeout: int = 300) -> None:
    with (work / "native-smoke.log").open("ab") as log:
        subprocess.run(command, env=env, cwd=work, check=True, timeout=timeout,
                       stdout=log, stderr=subprocess.STDOUT)


def installer_tree_usage(root: Path) -> dict:
    files = total_bytes = 0
    for index, candidate in enumerate(root.rglob("*")):
        if index >= 100_000:
            return {"files": files, "bytes": total_bytes, "truncated": True}
        if not candidate.is_symlink() and candidate.is_file():
            try:
                total_bytes += candidate.stat().st_size
                files += 1
            except FileNotFoundError:
                # The installer can rename temporary files while we sample.
                continue
    return {"files": files, "bytes": total_bytes, "truncated": False}


def installer_snapshot(pid: int, install: Path) -> dict:
    """Run only in the bounded Windows diagnostic child; never return user text."""
    import ctypes
    from ctypes import wintypes
    import psutil

    root = psutil.Process(pid)
    processes = [root, *root.children(recursive=True)]
    identities: dict[str, int] = {}
    cpu_seconds = read_bytes = write_bytes = unavailable = 0
    live_pids = set()
    known = {"powershell.exe", "pwsh.exe", "cmd.exe", "tasklist.exe", "findstr.exe", "7za.exe"}
    for process in processes:
        try:
            name = PureWindowsPath(process.exe()).name.lower()
            identity = "installer" if process.pid == pid else name if name in known else "other"
            identities[identity] = identities.get(identity, 0) + 1
            live_pids.add(process.pid)
            cpu = process.cpu_times()
            cpu_seconds += cpu.user + cpu.system
            io = process.io_counters()
            read_bytes += io.read_bytes
            write_bytes += io.write_bytes
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            unavailable += 1

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    windows = {"total": 0, "visible": 0, "titled": 0}

    @callback_type
    def visit(hwnd, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value in live_pids:
            windows["total"] += 1
            windows["visible"] += int(bool(user32.IsWindowVisible(hwnd)))
            # Do not retrieve titles: even a dialog title can contain user data.
            windows["titled"] += int(user32.GetWindowTextLengthW(hwnd) > 0)
        return True

    user32.EnumWindows(visit, 0)
    installed = installer_tree_usage(install)
    temporary = installer_tree_usage(install.parent / "tmp")
    stage = ("installed-files-present" if installed["files"] else
             "temporary-files-only" if temporary["files"] else "no-files-yet")
    return {"processes": identities, "unavailableProcesses": unavailable,
            "cpuSeconds": cpu_seconds, "readBytes": read_bytes, "writeBytes": write_bytes,
            "windows": windows, "installed": installed, "temporary": temporary,
            "observedStage": stage, "workVolumeFreeBytes": shutil.disk_usage(install.parent).free}


def installer_diagnostics(pid: int, env: dict[str, str], work: Path) -> dict:
    # Keep introspection out of the supervisor: a blocked OS query must not
    # turn the installer timeout itself into an unbounded hang.
    probe = ("import json,runpy,sys; sys.path.insert(0,sys.argv[1]); "
             "ns=runpy.run_path(sys.argv[2]); "
             "print(json.dumps(ns['installer_snapshot'](int(sys.argv[3]),ns['Path'](sys.argv[4]))))")
    try:
        result = subprocess.run([sys.executable, "-c", probe, str(Path(__file__).resolve().parents[2]),
                                 str(Path(__file__).resolve()), str(pid), str(work / "install")],
                                env=env, cwd=work, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, check=True, timeout=10)
        return json.loads(result.stdout)
    except (subprocess.SubprocessError, OSError, ValueError):
        # Child errors can embed command lines or paths; never forward them.
        return {"diagnostics": "unavailable"}


# Hosted Windows probe 48032663309: the 1,991,335,623-byte EXE was still
# extracting/copying at 300s (193 CPU seconds, 14,212,896,327 bytes written,
# 29,349 installed files + 64,038 temporary files, 215 GB free, no visible
# windows). Give that full payload a bounded 15-minute rehearsal, not a
# five-minute small-installer assumption. Progress never substitutes for exit 0.
NSIS_INSTALL_TIMEOUT_SECONDS = 900


def run_nsis(artifact: str, destination: str, env: dict[str, str], work: Path, *,
             artifact_size: int | None = None) -> None:
    command = nsis_command(artifact, destination)
    with (work / "native-smoke.log").open("ab") as log:
        def record(phase: str, **data) -> None:
            log.write((json.dumps({"installerPhase": phase, **data}) + "\n").encode("utf-8"))
            log.flush()

        record("starting", artifactBytes=artifact_size, installTimeoutSeconds=NSIS_INSTALL_TIMEOUT_SECONDS,
               workVolumeFreeBytes=shutil.disk_usage(work).free)
        started = time.monotonic()
        deadline = started + NSIS_INSTALL_TIMEOUT_SECONDS
        next_observation = started + 30
        process = subprocess.Popen(command, env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT)
        try:
            while True:
                try:
                    # Startup and every diagnostic consume the same fixed budget.
                    now = time.monotonic()
                    remaining = deadline - now
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, NSIS_INSTALL_TIMEOUT_SECONDS)
                    code = process.wait(timeout=max(0, min(next_observation - now, remaining)))
                except subprocess.TimeoutExpired:
                    snapshot = installer_diagnostics(process.pid, env, work)
                    # A diagnostic crossing the deadline is the final observation,
                    # not permission for another wait or another diagnostic grace.
                    elapsed = time.monotonic() - started
                    expired = elapsed >= NSIS_INSTALL_TIMEOUT_SECONDS
                    record("timed-out" if expired else "still-running", elapsedSeconds=elapsed,
                           **{**snapshot, "workVolumeFreeBytes": shutil.disk_usage(work).free})
                    if expired:
                        raise subprocess.TimeoutExpired(command, NSIS_INSTALL_TIMEOUT_SECONDS) from None
                    # Stay on the original cadence; skip missed slots rather
                    # than replaying observations after startup or a slow probe.
                    next_observation = started + (int(elapsed // 30) + 1) * 30
                else:
                    break
            if code != 0:
                record("exited-nonzero", exitCode=code)
                raise subprocess.CalledProcessError(code, command)
            record("exited-zero")
        except BaseException:
            # Match subprocess.run's failure cleanup, never turn a kill into success.
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            raise


def install_package(request: SmokeRequest, env: dict[str, str]) -> Path:
    install = request.work / "install"
    install.mkdir()
    if request.format == "nsis":
        run_nsis(str(request.artifact), str(install), env, request.work,
                 artifact_size=request.artifact.stat().st_size)
    elif request.format == "zip":
        admit_zip(request.artifact)
        if request.platform == "darwin":
            run_native(["/usr/bin/ditto", "-x", "-k", "--rsrc", "--extattr", "--acl",
                        str(request.artifact), str(install)], env, request.work)
        else:
            with zipfile.ZipFile(request.artifact) as archive:
                archive.extractall(install)
    else:
        mount = request.work / "mount"
        mount.mkdir()
        run_native(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                    "-mountpoint", str(mount), str(request.artifact)], env, request.work)
        try:
            apps = list(mount.glob("*.app"))
            if len(apps) != 1 or apps[0].is_symlink():
                raise ValueError("DMG must contain exactly one top-level application directory")
            run_native(["/usr/bin/ditto", "--rsrc", "--extattr", "--acl", str(apps[0]),
                        str(install / apps[0].name)], env, request.work)
        finally:
            run_native(["/usr/bin/hdiutil", "detach", str(mount)], env, request.work)
    for candidate in install.rglob("*"):
        if candidate.is_symlink() and not candidate.resolve().is_relative_to(install):
            raise ValueError("installed symlink escapes package")
    return install


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()



def sandbox_paths(work: Path, platform: str, config: dict, *,
                  native_folders: NativeFolders | None = None) -> tuple[Path, Path]:
    validate_config(config)
    if config["identity"]["appId"].lower().startswith("com.nousresearch."):
        raise ValueError("fork smoke refuses official application identity")
    suffix = config["isolation"]["dataDirSuffix"]
    if platform == "win32":
        if native_folders is None:
            raise ValueError("Windows requires native known-folder preflight")
        hermes = native_folders.local_app_data / ("hermes" + suffix)
        app_data = native_folders.app_data
    else:
        home = work / "os-home"
        hermes = home / (".hermes" + suffix)
        app_data = home / "Library/Application Support"
    return hermes, app_data / (config["identity"]["appNamePascal"] + suffix)


def require_fresh_profile(hermes_home: Path, user_data: Path) -> None:
    if any(root.exists() or root.is_symlink() for root in (hermes_home, user_data)):
        raise ValueError("smoke requires a fresh VM per format; refusing preexisting fork profile/userData")


def windows_observer_descriptor() -> dict[str, str]:
    """Admit the already-running harness ABI and its installed native dependency."""
    try:
        import psutil
        from psutil import _psplatform

        python = Path(sys.executable).resolve(strict=True)
        module = Path(psutil.__file__).resolve(strict=True)
        site = module.parent.parent
        extension = Path(_psplatform.cext.__file__).resolve(strict=True)
        if (not python.is_file() or module.parent.name != "psutil"
                or not extension.is_file() or not extension.is_relative_to(site / "psutil")):
            raise ValueError("origin")
        return {"scope": "bundled", "python": str(python), "sitePackages": str(site)}
    except (ImportError, OSError, ValueError, TypeError):
        raise ValueError("Windows observer runtime admission failed") from None


def write_observer_descriptor(path: Path, descriptor: dict[str, str]) -> None:
    descriptor_fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor_fd, "w", encoding="utf-8") as stream:
        json.dump(descriptor, stream)


def execute_smoke(request: SmokeRequest, arch: str, node: str) -> None:
    # Dependency/preflight failure occurs before installation and emits no receipt.
    driver = Path(__file__).with_name("smoke-driver.mjs")
    native_folders = read_windows_folders() if request.platform == "win32" else None
    hermes_home, user_data = sandbox_paths(request.work, request.platform, request.config, native_folders=native_folders)
    # Each format needs its own fresh hosted VM. Never wipe a previous profile.
    require_fresh_profile(hermes_home, user_data)
    inherited = dict(os.environ)
    env = child_environment(inherited, request.work, native_folders=native_folders)
    record_environment_diagnostics(inherited, env)
    request.work.mkdir(parents=True, exist_ok=False)
    work_directories = ["HERMES_HOME", "HERMES_DESKTOP_USER_DATA_DIR", "XDG_CONFIG_HOME",
                        "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR"]
    if native_folders is None:
        work_directories.extend(["HOME", "APPDATA", "LOCALAPPDATA"])
    for name in work_directories:
        Path(env[name]).mkdir(parents=True, exist_ok=True)
    run_native([node, str(driver), "--preflight"], env, request.work)
    observer = None
    if request.platform == "win32":
        observer = windows_observer_descriptor()
        descriptor_path = request.work / "observer-descriptor.json"
        write_observer_descriptor(descriptor_path, observer)
        run_native([node, str(driver), "--actual-observer-probe", str(descriptor_path)], env, request.work, timeout=120)
    artifact_sha256 = sha256_file(request.artifact)
    install = install_package(request, env)
    exe, resources = discover_install(install, request.config, request.platform)
    if request.platform == "darwin":
        validate_macos_signature(resources.parent.parent, request.config["identity"]["appId"])
    stamp = validate_install(resources, request, arch)
    validate_bundled_bitwarden(resources, stamp, request.work, env)
    os_home = Path(env["HOME"])
    # NSIS must not have launched or initialized the profile during install.
    # The live driver rechecks absence, then creates only these admitted roots.
    require_fresh_profile(hermes_home, user_data)
    nonce = secrets.token_hex(32)
    proof_path = request.work / "live-proof.json"
    payload = resources / "agent-payload"
    spec = {"platform": request.platform, "arch": arch, "commit": request.commit,
            "exe": str(exe), "resources": str(resources), "payloadRoot": str(payload),
            "work": str(request.work), "osHome": str(os_home), "hermesHome": str(hermes_home),
            "userData": str(user_data),
            "nonce": nonce, "proof": str(proof_path), "appName": request.config["identity"]["displayName"],
            "version": stamp["displayVersion"], "updateMechanism": stamp["updateMechanism"]}
    if observer is not None:
        spec["observer"] = observer
    spec_path = request.work / "driver-spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    run_native([node, str(driver), str(spec_path)], env, request.work, timeout=420)
    if sha256_file(request.artifact) != artifact_sha256 or sha256_file(request.config_path) != request.config_sha256:
        raise ValueError("artifact or distribution config changed during smoke")
    # Recheck the exact installed stamp after the app closes.
    if validate_install(resources, request, arch) != stamp:
        raise ValueError("installed stamp changed while running")
    receipt = make_receipt(request, arch, stamp, artifact_sha256,
                           json.loads(proof_path.read_text(encoding="utf-8-sig")), nonce)
    request.out.parent.mkdir(parents=True, exist_ok=True)
    with request.out.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True, type=Path)
    parser.add_argument("--distribution-config", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        # Gate before any Hermes imports, filesystem writes, or native commands.
        admit_actions(dict(os.environ))
        from hermes_platform.host.facts import native_arch, process_arch
        from hermes_platform.resolver.core import locate_command
        actual = native_arch()
        if actual != process_arch():
            raise ValueError("native Python required; emulation is not smoke coverage")
        arch = {"amd64": "x64"}.get(actual, actual)
        admit_runner(dict(os.environ), sys.platform, arch)
        request = admit_inputs(artifact=args.artifact, distribution_config=args.distribution_config,
                               commit=args.commit, work=args.work, out=args.out, platform=sys.platform)
        node = locate_command("node").command
        if not node:
            raise ValueError("PM-provisioned native Node and frozen tests-js dependencies are required")
        execute_smoke(request, arch, node[0])
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"fork smoke: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())