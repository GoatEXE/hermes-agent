"""Shared delivery-name policy; runtime controls never come from secret bindings."""

import re

from terminal_backends.local import build_subprocess_env, _user_tools_first

_RESERVED = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "TZ", "SHELL", "PWD", "OLDPWD", "ENV", "IFS", "CDPATH",
    "SHELLOPTS", "BASHOPTS", "PS4", "GLOBIGNORE", "ZDOTDIR", "PROMPT_COMMAND", "SUDO_ASKPASS",
    "SSH_ASKPASS", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT",
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA",
    "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMW6432",
    "ALLUSERSPROFILE", "PUBLIC", "OS", "USERNAME", "USERDOMAIN", "COMPUTERNAME",
})
_PREFIXES = ("BASH", "BW", "OP_", "LD", "DYLD", "PYTHON", "TMP", "TEMP", "HERMES", "XDG_", "GIT_",
             "LC_", "ZSH", "MSYS", "CYGWIN", "PROCESSOR_", "NUMBER_OF_PROCESSORS")


def valid_delivery_name(name: str) -> bool:
    """Use the same case-folded runtime policy before fetch and before spawn."""
    return (isinstance(name, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", name) is not None
            and name not in _RESERVED and not name.startswith(_PREFIXES))


def clean_environment(base: dict[str, str], family: str, private: str) -> dict[str, str]:
    """Construct a fresh allowlisted env; native Windows names are case-insensitive."""
    keep = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "USER", "LOGNAME"}
    if family == "win32":
        base = {key.upper(): value for key, value in base.items()}
        keep.update({"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "OS"})
        if not base.get("SYSTEMROOT"):
            raise ValueError("Secure command environment unavailable.")
    env = {key: value for key, value in base.items() if key in keep}
    env.update(HOME=private, TMPDIR=private)
    if family == "win32":
        env.update(TMP=private, TEMP=private, USERPROFILE=private, APPDATA=private, LOCALAPPDATA=private,
                   PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
                   MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*", MSYS2_ENV_CONV_EXCL="*")
    return env


def child_environment(family: str, private: str) -> dict[str, str]:
    base = build_subprocess_env(strip_launch_profile=True)
    if family == "win32":
        base = {key.upper(): value for key, value in base.items()}
        base["PATH"] = _user_tools_first(base.get("PATH", ""))
    return clean_environment(base, family, private)
