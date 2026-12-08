"""Validate updater feeds against selected release bytes, not remote defaults."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from ruamel.yaml import YAML

from scripts.fork_release.assets import asset_path


@dataclass(frozen=True)
class FeedScope:
    repository: str
    tag: str
    version: str


def _basename(url: object, scope: FeedScope) -> str:
    if not isinstance(url, str) or any(ord(char) < 32 for char in url):
        raise ValueError('Invalid updater artifact URL')
    parsed = urlsplit(url)
    if parsed.query or parsed.fragment:
        raise ValueError('Updater artifact URL must not redirect')
    if parsed.scheme or parsed.netloc:
        prefix = f'/{scope.repository}/releases/download/{quote(scope.tag, safe="")}/'
        if parsed.scheme != 'https' or parsed.netloc != 'github.com' or not parsed.path.startswith(prefix):
            raise ValueError('Updater artifact must belong to the selected fork release')
        return unquote(parsed.path[len(prefix):])
    return unquote(parsed.path)


def _verify_entry(root: Path, entry: dict, scope: FeedScope) -> str:
    if not isinstance(entry, dict):
        raise ValueError('Invalid updater file entry')
    name = _basename(entry.get('url'), scope)
    path = asset_path(root, name)
    size, encoded = entry.get('size'), entry.get('sha512')
    if type(size) is not int or size != path.stat().st_size or not isinstance(encoded, str):
        raise ValueError('Updater artifact size or digest is missing or stale')
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha512').digest()
    if base64.b64decode(encoded, validate=True) != digest:
        raise ValueError('Updater artifact digest does not match final bytes')
    return name


def validate_feed(directory: Path, feed_name: str, scope: FeedScope) -> tuple[str, ...]:
    """Return only local artifact basenames referenced by this updater feed."""
    root = directory.resolve(strict=True)
    feed = YAML(typ='safe', pure=True).load(asset_path(root, feed_name).read_text(encoding='utf-8-sig'))
    if not isinstance(feed, dict) or feed.get('version') != scope.version:
        raise ValueError('Updater feed version does not match the selected release')
    entries = feed.get('files')
    if not isinstance(entries, list) or not entries:
        raise ValueError('Updater feed must reference release files')
    names = tuple(_verify_entry(root, entry, scope) for entry in entries)
    if 'path' in feed and _basename(feed['path'], scope) not in names:
        raise ValueError('Updater legacy path must reference a verified release file')
    if 'sha512' in feed:
        legacy_name = _basename(feed.get('path'), scope)
        selected = next(entry for entry, name in zip(entries, names) if name == legacy_name)
        if feed['sha512'] != selected['sha512']:
            raise ValueError('Updater legacy digest must match the verified file entry')
    return names
