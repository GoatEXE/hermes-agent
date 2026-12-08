"""Package admitted distributions using the full native driver's built products."""
from __future__ import annotations

from pathlib import Path
import os

from scripts.bundles.desktop import flavored_assets, run
from scripts.bundles.desktop_inputs import packaging_environment


# Windows portable ZIP must be rebundled with its own external/manual stamp.
_PLANS = {
    "win32": (("nsis", ("--win", "nsis"), "nsis"), ("zip", ("--win", "zip"), "portable")),
    "darwin": (("dmg", ("--mac", "dmg"), "macos"), ("zip", ("--mac", "zip"), "macos")),
    "linux": (("AppImage", ("--linux", "AppImage"), "linux"),),
}


def distribution_plans(target: str):
    platform = target.split("-", 1)[0]
    if platform not in _PLANS:
        raise ValueError("unsupported native distribution target")
    return _PLANS[platform]


def distribution_arguments(request) -> list[str]:
    return ["--distribution-config", request.distribution["path"]]


def preparation_arguments(request) -> list[str]:
    if request.distribution is None:
        return []
    formats = [fmt for _, args, _ in distribution_plans(request.target) for fmt in args[1:]]
    return [*distribution_arguments(request), *[arg for fmt in dict.fromkeys(formats) for arg in ("--format", fmt)]]


def package_distribution(prepared, env: dict[str, str], icons: Path) -> None:
    request = prepared.request
    desktop = request.source / "apps/desktop"
    node = str(prepared.node)
    for format_name, targets, output in distribution_plans(request.target):
        run([node, "scripts/write-build-stamp.mjs", *distribution_arguments(request),
             "--distribution-format", format_name, "--distribution-sha256", request.distribution["sha256"]],
            cwd=desktop, env=env)
        with flavored_assets(icons / "apps/desktop/assets", desktop / "assets"):
            run([node, "scripts/build/desktop.mjs", "--source", str(request.source), "--icons", str(icons),
                 "--stamp", str(desktop / "build/install-stamp.json"), "--native-deps", str(prepared.native),
                 "--out", str(desktop / "dist")], cwd=request.source, env=env)
            run([node, "scripts/run-electron-builder.mjs", "--prepared", str(prepared.packager),
                 "--native-deps", str(prepared.native), *distribution_arguments(request), *targets,
                 f"-c.extraMetadata.version={request.version}", f"-c.directories.output=release/{output}"],
                cwd=desktop, env=packaging_environment(env, os.environ, request.target))
