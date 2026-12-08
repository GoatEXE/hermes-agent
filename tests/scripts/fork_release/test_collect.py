"""Final-byte collection uses explicit native outputs, not recursive release globs."""
import importlib
import json
import os
import shutil

import pytest

from scripts.fork_release.assets import write_checksums


def config_file(tmp_path):
    config = tmp_path / 'distribution.json'
    config.write_text(json.dumps({
        'schemaVersion': 1, 'type': 'github-releases', 'repository': 'GoatEXE/hermes-agent',
        'channel': 'nightly', 'requireSignatures': False,
        'identity': {'appId': 'com.example.preview', 'displayName': 'Test Preview',
                     'appNamePascal': 'TestPreview', 'artifactNamePascal': 'TestPreview',
                     'windowsExecutableName': 'test-preview', 'cliName': 'test-preview'},
        'isolation': {'dataDirSuffix': '-test-preview'},
    }))
    return config


def native_fixture(tmp_path, platform):
    release = tmp_path / 'release'
    prefix = 'TestPreview-1.2.3-nightly.7'
    if platform == 'win32':
        names = {'nsis/' + prefix + '-win-x64.exe',
                 'nsis/' + prefix + '-win-x64.exe.blockmap', 'nsis/nightly.yml',
                 'portable/' + prefix + '-win-x64-portable.zip'}
    else:
        names = {'macos/' + prefix + '-mac-arm64.dmg',
                 'macos/' + prefix + '-mac-arm64.dmg.blockmap',
                 'macos/' + prefix + '-mac-arm64.zip',
                 'macos/' + prefix + '-mac-arm64.zip.blockmap', 'macos/nightly-mac.yml'}
    expected = {}
    for name in names:
        path = release / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = b'fixture final bytes\x00\xff:' + name.encode()
        path.write_bytes(data)
        expected[path.name] = data
    for name in ['nsis/.env', 'macos/builder-debug.yml', 'macos/config.json',
                 'macos/mac-arm64/unpacked.zip', 'nsis/Other-1.2.3-win-x64.exe',
                 'nsis/TestPreview-9.9.9-win-x64.exe']:
        path = release / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'never export this')
    return release, expected


@pytest.mark.parametrize('platform', ['win32', 'darwin'])
def test_collect_exports_only_exact_native_files_preserving_bytes(tmp_path, platform, capsys):
    collect = importlib.import_module('scripts.fork_release.collect')
    release, expected = native_fixture(tmp_path, platform)
    out = tmp_path / 'assets'
    collect.main(['native', '--release', str(release), '--out', str(out),
                  '--config', str(config_file(tmp_path)), '--version', '1.2.3-nightly.7',
                  '--platform', platform])
    assert {path.name: path.read_bytes() for path in out.iterdir()} == expected
    assert capsys.readouterr().out.splitlines() == sorted(expected)


@pytest.mark.parametrize('link', ['missing', 'symlink', 'hardlink'])
def test_collection_refuses_nonregular_source_before_copying(tmp_path, link):
    collect = importlib.import_module('scripts.fork_release.collect')
    release, _ = native_fixture(tmp_path, 'win32')
    source = release / 'nsis' / 'nightly.yml'
    source.unlink()
    target = tmp_path / 'outside.yml'
    target.write_bytes(b'outside')
    creators = {'missing': lambda: None, 'symlink': lambda: source.symlink_to(target),
                'hardlink': lambda: os.link(target, source)}
    creators[link]()
    out = tmp_path / 'assets'
    with pytest.raises(ValueError):
        collect.collect_native(release, out, config_file(tmp_path), '1.2.3-nightly.7', 'win32')
    assert not out.exists()


@pytest.mark.parametrize('location', ['release', 'release/nsis', 'assets'])
def test_collection_refuses_linked_directories(tmp_path, location):
    collect = importlib.import_module('scripts.fork_release.collect')
    release, _ = native_fixture(tmp_path, 'win32')
    selected = tmp_path / location
    target = tmp_path / 'elsewhere'
    if selected.exists():
        shutil.move(selected, target)
    else:
        target.mkdir()
    selected.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError):
        collect.collect_native(release, tmp_path / 'assets', config_file(tmp_path),
                               '1.2.3-nightly.7', 'win32')


def test_collection_refuses_collision_before_copying(tmp_path):
    collect = importlib.import_module('scripts.fork_release.collect')
    release, _ = native_fixture(tmp_path, 'win32')
    out = tmp_path / 'assets'
    out.mkdir()
    (out / 'nightly.yml').write_bytes(b'keep existing bytes')
    with pytest.raises(ValueError):
        collect.collect_native(release, out, config_file(tmp_path), '1.2.3-nightly.7', 'win32')
    assert list(out.iterdir()) == [out / 'nightly.yml']
    assert (out / 'nightly.yml').read_bytes() == b'keep existing bytes'


def test_collection_refuses_config_prefix_traversal(tmp_path):
    collect = importlib.import_module('scripts.fork_release.collect')
    release, _ = native_fixture(tmp_path, 'win32')
    config = config_file(tmp_path)
    policy = json.loads(config.read_text())
    policy['identity']['artifactNamePascal'] = '../outside'
    config.write_text(json.dumps(policy))
    with pytest.raises(ValueError):
        collect.collect_native(release, tmp_path / 'assets', config, '1.2.3-nightly.7', 'win32')
    assert not (tmp_path / 'assets').exists()


def test_merge_preserves_flat_same_run_artifacts_and_rejects_collisions(tmp_path, capsys):
    collect = importlib.import_module('scripts.fork_release.collect')
    sources = [tmp_path / name for name in ('windows', 'mac')]
    for index, source in enumerate(sources):
        source.mkdir()
        (source / f'package{index}.zip').write_bytes(bytes([index, 255]))
    out = tmp_path / 'assembled'
    collect.main(['merge', '--sources', *(str(path) for path in sources), '--out', str(out)])
    assert capsys.readouterr().out.splitlines() == ['package0.zip', 'package1.zip']
    assert (out / 'package1.zip').read_bytes() == b'\x01\xff'
    (sources[1] / 'package0.zip').write_bytes(b'collision')
    with pytest.raises(ValueError, match='Duplicate'):
        collect.merge(sources, tmp_path / 'failed')
    assert not (tmp_path / 'failed').exists()


@pytest.mark.parametrize('name', ['.env', 'unpacked', 'auth.json'])
def test_merge_rejects_hidden_nested_or_non_release_entries(tmp_path, name):
    collect = importlib.import_module('scripts.fork_release.collect')
    source = tmp_path / 'source'
    source.mkdir()
    entry = source / name
    if name == 'unpacked':
        entry.mkdir()
    else:
        entry.write_bytes(b'not admitted')
    with pytest.raises(ValueError):
        collect.merge([source], tmp_path / 'out')


@pytest.mark.parametrize(('source', 'base'), [('1.2.3', '1.2.3'), ('2.3.4.dev8', '2.3.4'),
                                             ('3.4.5rc1+local', '3.4.5')])
def test_metadata_reads_project_version_and_emits_explicit_base_tag(tmp_path, source, base, capsys):
    collect = importlib.import_module('scripts.fork_release.collect')
    project = tmp_path / 'pyproject.toml'
    project.write_text(f'[project]\nversion = "{source}"\n')
    collect.main(['metadata', '--project', str(project), '--config', str(config_file(tmp_path)),
                  '--run-number', '7'])
    assert dict(row.split('=', 1) for row in capsys.readouterr().out.splitlines()) == {
        'source-version': source, 'base-tag': 'v' + base,
        'version': base + '-nightly.7', 'tag': 'v' + base + '-nightly.7',
        'prefix': 'TestPreview-' + base + '-nightly.7'}


@pytest.mark.parametrize('mutation', ['changed', 'missing', 'extra', 'extra-local', 'checksums', 'traversal'])
def test_verify_download_rejects_mismatched_remote_bytes(tmp_path, mutation):
    collect = importlib.import_module('scripts.fork_release.collect')
    expected = tmp_path / 'expected'
    expected.mkdir()
    (expected / 'package.zip').write_bytes(b'package bytes')
    write_checksums(expected, ['package.zip'])
    downloaded = tmp_path / 'downloaded'
    shutil.copytree(expected, downloaded)
    def traversal():
        bad = 'a' * 64 + '  ../outside.zip\n'
        (expected / 'SHA256SUMS').write_text(bad)
        (downloaded / 'SHA256SUMS').write_text(bad)

    mutations = {
        'changed': lambda: (downloaded / 'package.zip').write_bytes(b'bad bytes'),
        'missing': lambda: (downloaded / 'package.zip').unlink(),
        'extra': lambda: (downloaded / 'unlisted.zip').write_bytes(b'extra bytes'),
        'extra-local': lambda: (expected / 'unlisted.zip').write_bytes(b'extra bytes'),
        'checksums': lambda: (downloaded / 'SHA256SUMS').write_bytes(b'altered checksums'),
        'traversal': traversal,
    }
    mutations[mutation]()
    with pytest.raises(ValueError):
        collect.verify_download(expected, downloaded)


def test_verify_download_hashes_every_expected_file(tmp_path, capsys):
    collect = importlib.import_module('scripts.fork_release.collect')
    expected = tmp_path / 'expected'
    expected.mkdir()
    for name in ('package.zip', 'BUILD-MANIFEST.json', 'nightly.yml'):
        (expected / name).write_bytes(name.encode() + b'\x00\xff')
    write_checksums(expected, ['package.zip', 'BUILD-MANIFEST.json', 'nightly.yml'])
    downloaded = tmp_path / 'downloaded'
    shutil.copytree(expected, downloaded)
    collect.main(['verify', '--expected', str(expected), '--downloaded', str(downloaded)])
    assert capsys.readouterr().out.splitlines() == ['BUILD-MANIFEST.json', 'SHA256SUMS',
                                                 'nightly.yml', 'package.zip']
