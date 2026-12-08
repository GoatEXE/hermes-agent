"""Updater metadata is accepted only for the expected fork and exact final bytes."""
import base64
import hashlib
import importlib
import json

import pytest


def fixture_feed(tmp_path, *, url='preview-x64.exe', version='0.0.1-nightly.1'):
    content = b'fixture installer bytes'
    (tmp_path / 'preview-x64.exe').write_bytes(content)
    metadata = {'version': version, 'files': [
        {'url': url, 'sha512': base64.b64encode(hashlib.sha512(content).digest()).decode(),
         'size': len(content)}], 'path': url}
    (tmp_path / 'nightly.yml').write_text(json.dumps(metadata))


def test_feed_accepts_matching_relative_asset_bytes(tmp_path):
    feeds = importlib.import_module('scripts.fork_release.feeds')
    content = b'fixture installer bytes'
    (tmp_path / 'preview-x64.exe').write_bytes(content)
    metadata = {'version': '0.0.1-nightly.1', 'files': [
        {'url': 'preview-x64.exe', 'sha512': base64.b64encode(hashlib.sha512(content).digest()).decode(),
         'size': len(content)}], 'path': 'preview-x64.exe'}
    (tmp_path / 'nightly.yml').write_text(json.dumps(metadata))
    scope = feeds.FeedScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', '0.0.1-nightly.1')
    assert feeds.validate_feed(tmp_path, 'nightly.yml', scope) == ('preview-x64.exe',)


@pytest.mark.parametrize('url', [
    'https://github.com/NousResearch/hermes-agent/releases/download/v0.0.1-nightly.1/preview-x64.exe',
    'https://github.com/GoatEXE/hermes-agent/releases/download/wrong-tag/preview-x64.exe',
    'https://example.com/preview-x64.exe', '../preview-x64.exe',
    '//github.com/GoatEXE/hermes-agent/preview-x64.exe', 'preview-x64.exe?redirect=upstream'])
def test_feed_rejects_foreign_or_ambiguous_artifact_location(tmp_path, url):
    feeds = importlib.import_module('scripts.fork_release.feeds')
    fixture_feed(tmp_path, url=url)
    scope = feeds.FeedScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', '0.0.1-nightly.1')
    with pytest.raises(ValueError):
        feeds.validate_feed(tmp_path, 'nightly.yml', scope)


@pytest.mark.parametrize('mutation', ['bytes', 'version'])
def test_feed_rejects_stale_metadata(tmp_path, mutation):
    feeds = importlib.import_module('scripts.fork_release.feeds')
    fixture_feed(tmp_path, version='0.0.2' if mutation == 'version' else '0.0.1-nightly.1')
    if mutation == 'bytes':
        (tmp_path / 'preview-x64.exe').write_bytes(b'changed after metadata generation')
    scope = feeds.FeedScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', '0.0.1-nightly.1')
    with pytest.raises(ValueError):
        feeds.validate_feed(tmp_path, 'nightly.yml', scope)


def test_feed_rejects_stale_legacy_digest(tmp_path):
    feeds = importlib.import_module('scripts.fork_release.feeds')
    fixture_feed(tmp_path)
    path = tmp_path / 'nightly.yml'
    metadata = json.loads(path.read_text())
    metadata['sha512'] = base64.b64encode(hashlib.sha512(b'different build').digest()).decode()
    path.write_text(json.dumps(metadata))
    scope = feeds.FeedScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', '0.0.1-nightly.1')
    with pytest.raises(ValueError):
        feeds.validate_feed(tmp_path, 'nightly.yml', scope)


def test_feed_accepts_exact_selected_fork_download_url(tmp_path):
    feeds = importlib.import_module('scripts.fork_release.feeds')
    fixture_feed(tmp_path, url='https://github.com/GoatEXE/hermes-agent/releases/download/'
                             'v0.0.1-nightly.1/preview-x64.exe')
    scope = feeds.FeedScope('GoatEXE/hermes-agent', 'v0.0.1-nightly.1', '0.0.1-nightly.1')
    assert feeds.validate_feed(tmp_path, 'nightly.yml', scope) == ('preview-x64.exe',)
