"""Collect exact fork-native outputs; never recursively export a build tree."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import tomllib

from packaging.version import Version

from scripts.bundles.distribution.config import distribution_version, load_distribution
from scripts.fork_release.assets import asset_path


def native_files(config: dict, version: str, platform: str) -> list[Path]:
    distribution_version('v' + version, config['channel'])
    prefix = config['identity']['artifactNamePascal'] + '-' + version
    layouts = {
        'win32': [('nsis', prefix + '-win-x64.exe'),
                  ('nsis', prefix + '-win-x64.exe.blockmap'),
                  ('nsis', 'nightly.yml'), ('portable', prefix + '-win-x64-portable.zip')],
        'darwin': [('macos', prefix + '-mac-arm64.' + ext)
                   for ext in ('dmg', 'dmg.blockmap', 'zip', 'zip.blockmap')]
                  + [('macos', 'nightly-mac.yml')],
    }
    return [Path(folder) / name for folder, name in layouts[platform]]


def regular_file(path: Path) -> None:
    if (any(parent.is_symlink() for parent in (path, *path.parents))
            or not path.is_file() or path.stat().st_nlink != 1):
        raise ValueError('Expected an unlinked regular file: ' + str(path))


def copy_flat(selected: list[Path], out: Path) -> list[str]:
    if any(parent.is_symlink() for parent in (out, *out.parents)):
        raise ValueError('Output must not follow links')
    names = [path.name for path in selected]
    if len(set(names)) != len(names):
        raise ValueError('Duplicate asset names')
    for source in selected:
        regular_file(source)
        if (out / source.name).exists() or (out / source.name).is_symlink():
            raise ValueError('Refusing to overwrite ' + source.name)
    out.mkdir(parents=True, exist_ok=True)
    for source in selected:
        with source.open('rb') as incoming, (out / source.name).open('xb') as outgoing:
            shutil.copyfileobj(incoming, outgoing)
    return sorted(names)


def collect_native(release: Path, out: Path, config: Path, version: str, platform: str) -> list[str]:
    policy = load_distribution(config)['config']
    if (policy['repository'] != 'GoatEXE/hermes-agent' or policy['channel'] != 'nightly'
            or policy['requireSignatures'] is not False):
        raise ValueError('Expected the unsigned manual-preview fork policy')
    selected = [release / name for name in native_files(policy, version, platform)]
    return copy_flat(selected, out)


def merge(sources: list[Path], out: Path) -> list[str]:
    selected = []
    for source in sources:
        for path in source.iterdir():
            asset_path(source.resolve(strict=True), path.name)
            selected.append(path)
    return copy_flat(selected, out)


def metadata(project: Path, config: Path, run_number: str) -> list[str]:
    source = tomllib.loads(project.read_text(encoding='utf-8-sig'))['project']['version']
    parsed = Version(source)
    if parsed.epoch or len(parsed.release) != 3 or not re.fullmatch(r'[1-9]\d*', run_number):
        raise ValueError('Expected three-part source version and positive run number')
    policy = load_distribution(config)['config']
    if (policy['repository'] != 'GoatEXE/hermes-agent' or policy['channel'] != 'nightly'
            or policy['requireSignatures'] is not False):
        raise ValueError('Expected the unsigned manual-preview fork policy')
    base_tag = 'v' + parsed.base_version
    version = distribution_version(base_tag + '-nightly.' + run_number, policy['channel'])
    return [f'source-version={source}', f'base-tag={base_tag}', f'version={version}',
            f'tag=v{version}', f'prefix={policy["identity"]["artifactNamePascal"]}-{version}']


def verify_download(expected: Path, downloaded: Path) -> list[str]:
    for root in (expected, downloaded):
        regular_file(root / 'SHA256SUMS')
    sums = (expected / 'SHA256SUMS').read_bytes()
    if sums != (downloaded / 'SHA256SUMS').read_bytes():
        raise ValueError('Remote SHA256SUMS differs from the admitted local bytes')
    names = {'SHA256SUMS'}
    for row in sums.decode('utf-8').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+\-]*)', row)
        if match is None or match[2] in names:
            raise ValueError('Invalid or duplicate checksum entry')
        digest, name = match.groups()
        for root in (expected, downloaded):
            path = asset_path(root.resolve(strict=True), name)
            regular_file(root / name)
            with path.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
                    raise ValueError('Release asset bytes differ: ' + name)
        names.add(name)
    if len(names) == 1 or any({path.name for path in root.iterdir()} != names
                              for root in (expected, downloaded)):
        raise ValueError('Release asset set differs from the admitted set')
    return sorted(names)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    native = commands.add_parser('native')
    native.add_argument('--release', type=Path, required=True)
    native.add_argument('--out', type=Path, required=True)
    native.add_argument('--config', type=Path, required=True)
    native.add_argument('--version', required=True)
    native.add_argument('--platform', choices=['win32', 'darwin'], required=True)
    combine = commands.add_parser('merge')
    combine.add_argument('--sources', type=Path, nargs='+', required=True)
    combine.add_argument('--out', type=Path, required=True)
    meta = commands.add_parser('metadata')
    meta.add_argument('--project', type=Path, required=True)
    meta.add_argument('--config', type=Path, required=True)
    meta.add_argument('--run-number', required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('--expected', type=Path, required=True)
    verify.add_argument('--downloaded', type=Path, required=True)
    args = parser.parse_args(argv)
    handlers = {
        'native': lambda: collect_native(args.release, args.out, args.config, args.version, args.platform),
        'merge': lambda: merge(args.sources, args.out),
        'metadata': lambda: metadata(args.project, args.config, args.run_number),
        'verify': lambda: verify_download(args.expected, args.downloaded),
    }
    try:
        for line in handlers[args.command]():
            print(line)
    except (ValueError, OSError) as error:
        parser.exit(1, f'fork collect: {error}\n')


if __name__ == '__main__':
    main()
