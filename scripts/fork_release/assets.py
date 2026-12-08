"""Hash final release bytes; this does not establish install or signing success."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable


def asset_path(root: Path, name: str) -> Path:
    """Resolve one flat, releasable regular file without following links."""
    permitted = (name.endswith(('.exe', '.dmg', '.zip', '.blockmap', '.yml', '.tar.gz'))
                 or name in {'BUILD-MANIFEST.json', 'INSTALL.md'})
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+\-]*', name) is None or not permitted:
        raise ValueError('Invalid release asset name')
    path = root / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != root:
        raise ValueError('Release asset must be a local regular file')
    return path


def write_checksums(directory: Path, names: Iterable[str]) -> Path:
    """Write deterministic SHA256SUMS for the explicitly selected final assets."""
    root = directory.resolve(strict=True)
    destination = root / 'SHA256SUMS'
    if destination.is_symlink():
        raise ValueError('Checksum destination must not be a symbolic link')
    selected = [(name, asset_path(root, name)) for name in sorted(set(names))]
    rows = []
    for name, path in selected:
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        rows.append(f'{digest}  {name}\n')
    destination.write_text(''.join(rows), encoding='utf-8', newline='\n')
    return destination
