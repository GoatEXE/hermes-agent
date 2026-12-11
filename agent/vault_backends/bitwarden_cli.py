"""Passive Password Manager CLI discovery, shared by status and execution.

This is ``bw``, not the separate Secrets Manager ``bws`` executable.
"""

from pathlib import Path

from hermes_platform.resolver import locate_command


def find_bw(binary_path: str = "") -> Path | None:
    """Configured path → PATH → selected PM package; never install or run the CLI.

    Do not cache: a shared backend process can serve multiple profile tool stores.
    """
    if binary_path:
        found = locate_command(str(Path(binary_path).absolute()))
        return Path(binary_path) if found.found else None
    found = locate_command("bw")
    if found.found:
        return Path(found.command[0])
    import pm

    selected = pm.installed_package("bw")
    return selected.binary if selected is not None else None
