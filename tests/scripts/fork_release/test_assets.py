"""Artifact integrity checks use synthetic bytes, never live release data."""
import hashlib
import importlib

import pytest


def test_checksum_manifest_hashes_real_bytes_in_name_order(tmp_path):
    assets = importlib.import_module('scripts.fork_release.assets')
    (tmp_path / 'preview-x64.exe').write_bytes(b'fixture executable bytes')
    (tmp_path / 'preview-arm64.dmg').write_bytes(b'fixture disk image bytes')
    result = assets.write_checksums(tmp_path, ['preview-x64.exe', 'preview-arm64.dmg'])
    expected = ''.join(hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() + '  ' + name + '\n'
                       for name in ['preview-arm64.dmg', 'preview-x64.exe'])
    assert result == tmp_path / 'SHA256SUMS'
    assert result.read_text() == expected


@pytest.mark.parametrize('name', ['../outside.exe', 'nested/asset.exe', 'nested\\asset.exe',
                                'asset.exe\nforged', 'SHA256SUMS', '.env', 'auth.json'])
def test_manifest_rejects_non_asset_names_before_writing(tmp_path, name):
    assets = importlib.import_module('scripts.fork_release.assets')
    with pytest.raises(ValueError):
        assets.write_checksums(tmp_path, [name])
    assert not (tmp_path / 'SHA256SUMS').exists()


@pytest.mark.platforms('posix')
def test_manifest_rejects_symlink_input_and_output(tmp_path):
    assets = importlib.import_module('scripts.fork_release.assets')
    outside = tmp_path / 'outside'
    outside.write_bytes(b'do not overwrite')
    (tmp_path / 'preview.exe').symlink_to(outside)
    with pytest.raises(ValueError):
        assets.write_checksums(tmp_path, ['preview.exe'])
    (tmp_path / 'preview.exe').unlink()
    (tmp_path / 'preview.exe').write_bytes(b'fixture')
    (tmp_path / 'SHA256SUMS').symlink_to(outside)
    with pytest.raises(ValueError):
        assets.write_checksums(tmp_path, ['preview.exe'])
    assert outside.read_bytes() == b'do not overwrite'
