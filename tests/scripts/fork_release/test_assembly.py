"""Synthetic final assets and receipts test admission; these are not live build evidence."""
import base64
import hashlib
import importlib
import json

import pytest


def fixture_release(tmp_path):
    root = tmp_path / 'assets'
    root.mkdir()
    proofs = tmp_path / 'proofs'
    proofs.mkdir()
    config_hash = 'b' * 64
    commit = 'a' * 40
    packages = [('win32', 'x64', 'preview.exe'), ('win32', 'x64', 'preview-win.zip'),
                ('darwin', 'arm64', 'preview.dmg'), ('darwin', 'arm64', 'preview-mac.zip')]
    receipts = []
    for platform, arch, name in packages:
        data = ('synthetic ' + name).encode()
        (root / name).write_bytes(data)
        receipt = {'schemaVersion': 1, 'platform': platform, 'arch': arch,
                   'commit': commit, 'artifactName': name,
                   'artifactSHA256': hashlib.sha256(data).hexdigest(), 'configSHA256': config_hash,
                   'checks': {'installed': True, 'backendReady': True}}
        path = proofs / (name + '.json')
        path.write_text(json.dumps(receipt))
        receipts.append(path)
    for name in ('preview.exe', 'preview.dmg', 'preview-mac.zip'):
        (root / (name + '.blockmap')).write_bytes(b'synthetic blockmap')
    for feed_name, target in [('nightly.yml', 'preview.exe'), ('nightly-mac.yml', 'preview-mac.zip')]:
        data = (root / target).read_bytes()
        metadata = {'version': '0.0.1-nightly.1', 'files': [
            {'url': target, 'sha512': base64.b64encode(hashlib.sha512(data).digest()).decode(),
             'size': len(data)}]}
        (root / feed_name).write_text(json.dumps(metadata))
    return root, receipts, commit, config_hash


def test_assembly_binds_native_proofs_to_each_final_package(tmp_path):
    assembly = importlib.import_module('scripts.fork_release.assembly')
    root, receipts, commit, config_hash = fixture_release(tmp_path)
    scope = assembly.ReleaseScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', commit, config_hash)
    result = assembly.assemble(root, receipts, scope)
    manifest = json.loads(result.read_text())
    assert manifest['commit'] == commit
    assert manifest['repository'] == 'GoatEXE/hermes-agent'
    assert {item['name'] for item in manifest['packages']} == {
        'preview.exe', 'preview-win.zip', 'preview.dmg', 'preview-mac.zip'}
    checksums = (root / 'SHA256SUMS').read_text()
    assert '  BUILD-MANIFEST.json\n' in checksums
    for path in root.iterdir():
        if path.name != 'SHA256SUMS':
            assert f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n' in checksums


@pytest.mark.parametrize('mutation', ['missing', 'bytes', 'commit', 'config', 'check', 'duplicate'])
def test_assembly_refuses_unproven_or_changed_packages(tmp_path, mutation):
    assembly = importlib.import_module('scripts.fork_release.assembly')
    root, receipts, commit, config_hash = fixture_release(tmp_path)
    if mutation == 'missing':
        receipts.pop()
    elif mutation == 'bytes':
        (root / 'preview.exe').write_bytes(b'changed after install smoke')
    elif mutation == 'duplicate':
        receipts.append(receipts[0])
    else:
        receipt = json.loads(receipts[0].read_text())
        if mutation == 'commit':
            receipt['commit'] = 'c' * 40
        elif mutation == 'config':
            receipt['configSHA256'] = 'd' * 64
        else:
            receipt['checks']['backendReady'] = False
        receipts[0].write_text(json.dumps(receipt))
    scope = assembly.ReleaseScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', commit, config_hash)
    with pytest.raises(ValueError):
        assembly.assemble(root, receipts, scope)
    assert not (root / 'SHA256SUMS').exists()


def test_assembly_cli_emits_only_admitted_asset_names(tmp_path, capsys):
    assembly = importlib.import_module('scripts.fork_release.assembly')
    root, receipts, commit, _ = fixture_release(tmp_path)
    config = tmp_path / 'distribution.json'
    config.write_text(json.dumps({'repository': 'GoatEXE/hermes-agent'}))
    config_hash = hashlib.sha256(config.read_bytes()).hexdigest()
    for path in receipts:
        receipt = json.loads(path.read_text())
        receipt['configSHA256'] = config_hash
        path.write_text(json.dumps(receipt))
    unrelated = {'auth.json', '.env', 'unselected.zip', 'other.yml', 'proof.json'}
    for name in unrelated:
        (root / name).write_bytes(b'not a release asset')
    assembly.main(['--directory', str(root), '--config', str(config),
                   '--commit', commit, '--tag', 'v0.0.1-nightly.1',
                   '--receipts', *(str(path) for path in receipts)])
    exported = set(capsys.readouterr().out.splitlines())
    assert exported == {path.name for path in root.iterdir()} - unrelated
    assert exported.isdisjoint(unrelated)


def test_assembly_rejects_cross_platform_updater_feed(tmp_path):
    assembly = importlib.import_module('scripts.fork_release.assembly')
    root, receipts, commit, config_hash = fixture_release(tmp_path)
    (root / 'nightly.yml').write_bytes((root / 'nightly-mac.yml').read_bytes())
    scope = assembly.ReleaseScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', commit, config_hash)
    with pytest.raises(ValueError):
        assembly.assemble(root, receipts, scope)


def test_assembly_accepts_windows_bom_receipts(tmp_path):
    assembly = importlib.import_module('scripts.fork_release.assembly')
    root, receipts, commit, config_hash = fixture_release(tmp_path)
    receipts[0].write_bytes(b'\xef\xbb\xbf' + receipts[0].read_bytes())
    scope = assembly.ReleaseScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', commit, config_hash)
    assert assembly.assemble(root, receipts, scope).is_file()
