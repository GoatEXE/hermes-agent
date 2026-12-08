"""pm.shell(): the one place Hermes resolves the shell it runs commands with.

Owned by pm because the shell is a bundled tool on Windows (Git for Windows
carries bash.exe), and the store is the authority on whether it exists.
Callers that need bash (the terminal backend, `_find_bash`) call this instead
of hunting fixed locations.

Resolution order:
  1. Windows: the git Package's staged bash (via facts.json) — the store
     structurally guarantees it in a bundle; no hunt.
  2. Windows: explicit override, Program Files, per-user and PortableGit,
     then PATH —
     minus C:\\Windows\\System32\bash.exe (the WSL launcher stub, first on PATH
     on most machines; #116818) and WindowsApps\bash.exe (an MSIX alias that
     only spawns inside its package). See windows_bash_candidates().
  3. Provisioned PATH: shutil.which("bash") — the store dirs are on the
     process PATH after pm.activate() ran.
  4. POSIX fallback table for non-bundle / daemon-launch PATH edge cases
     (/usr/bin, /bin, the Nix profiles, then $SHELL when it is bash). A
     systemd/cron-launched gateway may have a minimal PATH and macOS /bin/bash
     is not on PATH by default, so `which` alone is not enough there. See
     posix_bash_candidates().
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import shutil
import string
import subprocess
from collections.abc import Mapping, Sequence
from functools import partial

from pm import paths
from pm.lock import Facts


def msys_bash_launch(argv: Sequence[str], env: Mapping[str, str]) -> tuple[str, dict[str, str]]:
    """Pair a literal MSYS command line with its required startup environment.

    Native Windows callers must pass the string to Popen with an explicit
    executable=argv[0], never through list2cmdline or shell=True. Git for
    Windows winsup/cygwin/dcrt0.cc quoted/build_argv/globify treats argv0
    specially: strip its outer quotes without touching its backslashes.
    For later arguments, globify collapses ALL quoted backslash pairs, not
    just those before quotes (unlike the CRT). Quote every word so neither
    wildcard nor @response-file expansion can reinterpret command text.

    Keep MSYS's usual startup glob mode, paired with this encoder, including
    for inherited descendant environments. Bash's own expansions are unchanged.
    Snapshot env and resolve case-insensitive MSYS aliases last-entry-wins,
    matching mapping overlay order; emit only MSYS, with final glob overriding
    any inherited noglob while preserving the winning value's other options.
    """
    if not argv or not argv[0] or '"' in argv[0]:
        raise ValueError("MSYS executable unavailable.")
    if any('\0' in argument for argument in argv):
        raise ValueError("MSYS command argument unavailable.")
    words = ['"' + argv[0] + '"']
    words.extend('"' + argument.replace('\\', '\\\\').replace('"', '\\"') + '"'
                 for argument in argv[1:])
    child_env = dict(env)
    msys_options = ''
    for key in tuple(child_env):
        if key.upper() == 'MSYS':
            msys_options = child_env.pop(key)
    child_env['MSYS'] = (msys_options + ' glob').strip()
    return ' '.join(words), child_env


def _staged_bash() -> str | None:
    """The git Package's bash.exe under the store (Windows bundles only)."""
    import platform

    if platform.system() != "Windows":
        return None
    facts_path = paths.facts_path()
    if not facts_path.is_file():
        return None
    try:
        facts = Facts(facts_path)
        fact = facts.get("git")
        if fact is None or "entry" not in fact:
            return None
        entry = paths.store_root() / fact["entry"]
        for candidate in (
            entry / "usr" / "bin" / "bash.exe",
            entry / "bin" / "bash.exe",
        ):
            if candidate.is_file():
                return str(candidate)
    except Exception:
        return None
    return None


# PATH dirs whose bash.exe is not a shell: System32 holds the WSL launcher
# stub (prints "no installed distributions", exits 1) and WindowsApps holds
# MSIX execution aliases that fail with WinError 5 from an arbitrary process.
_WINDOWS_BASH_STUB_DIRS = ("system32", "windowsapps")


def windows_bash_candidates(on_path: str | None, env: Mapping[str, str]) -> list[str]:
    """Ordered bash.exe candidates for a Windows host, as pure data: the
    explicit override and Git for Windows roots first, then ``on_path``
    (the ``shutil.which("bash")`` result) unless it is a stub. System32
    precedes Git on most PATHs (#116818)."""
    programfiles = env.get("ProgramFiles", r"C:\Program Files")
    candidates = []
    if env.get("HERMES_GIT_BASH_PATH"):
        candidates.append(env["HERMES_GIT_BASH_PATH"])
    roots = [ntpath.join(programfiles, "Git")]
    if env.get("ProgramFiles(x86)"):
        roots.append(ntpath.join(env["ProgramFiles(x86)"], "Git"))
    if env.get("LOCALAPPDATA"):
        roots.extend((ntpath.join(env["LOCALAPPDATA"], "hermes", "git"),
                      ntpath.join(env["LOCALAPPDATA"], "Programs", "Git")))
    for root in roots:
        candidates.extend((ntpath.join(root, "bin", "bash.exe"),
                           ntpath.join(root, "usr", "bin", "bash.exe")))
    if on_path:
        norm = ntpath.normpath(on_path).lower()
        if not any(stub in norm for stub in _WINDOWS_BASH_STUB_DIRS):
            candidates.append(on_path)
    return list(dict.fromkeys(candidates))


def _bash_starts(candidate: str, *, env: Mapping[str, str] | None = None) -> bool:
    """An existing bash.exe can still be broken or be a launcher stub."""
    run = subprocess.run if env is None else partial(subprocess.run, env=dict(env))
    try:
        return run(
            [candidate, "-c", "exit 0"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# Where bash lives when PATH does not list it: the distribution's own dirs, then the Nix profiles
# (NixOS and nix-darwin have no /usr/bin/bash, and a service unit's PATH names none of them).
_POSIX_BASH_DIRS = (
    "/usr/bin",
    "/bin",
    "/run/current-system/sw/bin",
    "/etc/profiles/per-user/$USER/bin",
    "$HOME/.nix-profile/bin",
    "/nix/var/nix/profiles/default/bin",
)


def posix_bash_candidates(env: Mapping[str, str]) -> list[str]:
    """Ordered bash candidates for a POSIX host whose PATH has no bash (a systemd,
    launchd or cron launch), as pure data. The login shell counts only when it is
    bash: every command script is bash syntax, and zsh or dash reads a redirection
    on an fd above 9 (``114>&-``) as the word ``114`` followed by ``>&-``, which
    closes the command's stdout."""
    candidates = [posixpath.join(string.Template(d).safe_substitute(env), "bash")
                  for d in _POSIX_BASH_DIRS]
    login_shell = env.get("SHELL", "")
    if posixpath.basename(login_shell) == "bash":
        candidates.append(login_shell)
    return list(dict.fromkeys(candidates))


def bash(*, probe_env: Mapping[str, str] | None = None) -> str | None:
    """Resolve bash, optionally replacing only its startup-probe environment.

    Candidate discovery keeps the operator's overrides and current PM scope.
    An explicit probe environment is snapshotted without changing the parent.
    """
    starts = _bash_starts if probe_env is None else partial(_bash_starts, env=dict(probe_env))
    staged = _staged_bash()
    if staged and starts(staged):
        return staged

    on_path = shutil.which("bash")
    if os.name == "nt":
        return next((c for c in windows_bash_candidates(on_path, os.environ)
                     if os.path.isfile(c) and starts(c)), None)
    if on_path:
        return on_path
    return next((c for c in posix_bash_candidates(os.environ)
                 if os.path.isfile(c) and os.access(c, os.X_OK)), None)
