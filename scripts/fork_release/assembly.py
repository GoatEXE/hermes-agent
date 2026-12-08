"""Bind final release assets to native install evidence before making a manifest.

Receipts must come from the same trusted CI run; hashes alone do not authenticate
an arbitrary receipt supplied by a third party.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from scripts.fork_release.assets import asset_path, write_checksums
from scripts.fork_release.feeds import FeedScope, validate_feed


@dataclass(frozen=True)
class ReleaseScope:
    repository: str
    tag: str
    commit: str
    config_sha256: str

    def __post_init__(self) -> None:
        if self.repository != 'GoatEXE/hermes-agent':
            raise ValueError('This publisher is restricted to the user fork')
        if not re.fullmatch(r'v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-nightly\.[1-9]\d*', self.tag):
            raise ValueError('Expected an explicit versioned nightly tag')
        if not re.fullmatch(r'[a-f0-9]{40}', self.commit) or not re.fullmatch(r'[a-f0-9]{64}', self.config_sha256):
            raise ValueError('Expected exact source and distribution digests')


@dataclass(frozen=True)
class PackageProof:
    name: str
    platform: str
    arch: str
    sha256: str
    size: int


def _package(root: Path, receipt_path: Path, scope: ReleaseScope) -> PackageProof:
    if receipt_path.is_symlink() or not receipt_path.is_file():
        raise ValueError('Expected a regular native proof file')
    receipt = json.loads(receipt_path.read_text(encoding='utf-8-sig'))
    if (receipt.get('schemaVersion') != 1 or receipt.get('commit') != scope.commit
            or receipt.get('configSHA256') != scope.config_sha256):
        raise ValueError('Native proof does not match this source and distribution')
    checks = receipt.get('checks', {})
    if checks.get('installed') is not True or checks.get('backendReady') is not True:
        raise ValueError('Native installation and backend checks must pass')
    name = receipt['artifactName']
    path = asset_path(root, name)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if receipt.get('artifactSHA256') != digest:
        raise ValueError('Package changed after native installation verification')
    return PackageProof(name, receipt['platform'], receipt['arch'], digest, path.stat().st_size)


def _verified_feeds(root: Path, packages: list[PackageProof], scope: ReleaseScope) -> set[str]:
    targets = {'nightly.yml': ('win32', '.exe'), 'nightly-mac.yml': ('darwin', '.zip')}
    by_name = {item.name: item for item in packages}
    feed_scope = FeedScope(scope.repository, scope.tag, scope.tag[1:])
    for feed_name, (platform, extension) in targets.items():
        references = set(validate_feed(root, feed_name, feed_scope))
        if not references <= by_name.keys():
            raise ValueError('Updater references a package without native proof')
        if (any(by_name[name].platform != platform for name in references)
                or not any(Path(name).suffix == extension for name in references)):
            raise ValueError('Updater feed references the wrong platform or installer format')
    return set(targets)


def assemble(directory: Path, receipt_paths: list[Path], scope: ReleaseScope) -> Path:
    """Admit Windows EXE/ZIP and Mac DMG/ZIP; hash only explicitly selected assets."""
    root = directory.resolve(strict=True)
    packages = [_package(root, path, scope) for path in receipt_paths]
    required = {('win32', 'x64', '.exe'), ('win32', 'x64', '.zip'),
                ('darwin', 'arm64', '.dmg'), ('darwin', 'arm64', '.zip')}
    actual = {(item.platform, item.arch, Path(item.name).suffix) for item in packages}
    names = {item.name for item in packages}
    if actual != required or len(packages) != len(required) or len(names) != len(packages):
        raise ValueError('Each required native format needs exactly one distinct proof')
    feeds = _verified_feeds(root, packages, scope)
    maps = {item.name + '.blockmap' for item in packages
            if item.platform == 'darwin' or item.name.endswith('.exe')}
    exports = names | maps | feeds
    if (root / 'INSTALL.md').exists():
        exports.add('INSTALL.md')
    for name in sorted(exports):
        asset_path(root, name)
    manifest = root / 'BUILD-MANIFEST.json'
    if manifest.is_symlink():
        raise ValueError('Build manifest must not be a symbolic link')
    body = {'schemaVersion': 1, 'repository': scope.repository, 'tag': scope.tag,
            'commit': scope.commit, 'configSHA256': scope.config_sha256,
            'packages': [asdict(item) for item in sorted(packages, key=lambda item: item.name)],
            'evidence': 'Native install and backend readiness; not external credential validation'}
    manifest.write_text(json.dumps(body, indent=2) + '\n', encoding='utf-8')
    write_checksums(root, exports | {'BUILD-MANIFEST.json'})
    return manifest


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--receipts', type=Path, nargs='+', required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--commit', required=True)
    args = parser.parse_args(argv)
    body = args.config.read_bytes()
    scope = ReleaseScope(json.loads(body)['repository'], args.tag, args.commit,
                         hashlib.sha256(body).hexdigest())
    assemble(args.directory, args.receipts, scope)
    for row in (args.directory / 'SHA256SUMS').read_text(encoding='utf-8-sig').splitlines():
        print(row.split('  ', 1)[1])
    print('SHA256SUMS')


if __name__ == '__main__':
    main()
