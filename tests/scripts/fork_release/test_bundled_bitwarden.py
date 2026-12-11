"""A detected bundled CLI must execute after packaging without touching an account."""
import os
import sys

import pytest

from pm.lock import Facts, Lockfile
from scripts.fork_release import smoke


@pytest.fixture
def bundled_bw(tmp_path):
    resources = tmp_path / "Resources"
    root = resources / "agent-payload"
    tools = root / "tools"
    source = root / "hermes-agent"
    source.mkdir(parents=True)
    tools.mkdir()
    lock_path = source / "pm/lock.json"
    lock_path.parent.mkdir()
    lock = Lockfile(lock_path)
    artifact = "a" * 64
    lock.set_pin("bw", "fixture", {"darwin-arm64": {"url": "https://example.invalid/bw.zip", "sha256": artifact}})
    lock.save()
    binary = tools / "bw-fixture" / "bw"
    binary.parent.mkdir()
    binary.write_text(f"#!{sys.executable}\nimport os,pathlib\n"
                      "p=pathlib.Path(os.environ['BITWARDENCLI_APPDATA_DIR'])\n"
                      "assert p.is_dir()\nassert 'BW_SESSION' not in os.environ\n"
                      "(p/'probe-ran').write_text('isolated')\nprint('fixture')\n")
    binary.chmod(0o755)
    Facts(tools / "facts.json").record("bw", "fixture", binary.parent.name, {}, tools,
        target="darwin-arm64", artifacts=[artifact])
    stamp = {"platform": "darwin", "arch": "arm64", "runtime": {"toolsDir": "tools", "repoDir": "hermes-agent"}}
    work = tmp_path / "work"
    work.mkdir()
    return resources, stamp, work, binary


@pytest.mark.platforms("posix")
def test_bundled_cli_runs_in_private_probe_home_and_rejects_post_pack_damage(bundled_bw, monkeypatch):
    resources, stamp, work, binary = bundled_bw
    monkeypatch.setenv("BW_SESSION", "never-forward")
    smoke.validate_bundled_bitwarden(resources, stamp, work, dict(os.environ))
    assert (work / "bitwarden-probe" / "probe-ran").is_file()
    binary.write_text(f"#!{sys.executable}\nraise SystemExit(17)\n")
    with pytest.raises(ValueError, match="Bitwarden CLI"):
        smoke.validate_bundled_bitwarden(resources, stamp, work, {})


@pytest.mark.platforms("posix")
def test_bundled_cli_refuses_missing_or_wrong_pin_before_execution(bundled_bw):
    resources, stamp, work, binary = bundled_bw
    facts_path = binary.parent.parent / "facts.json"
    facts = Facts(facts_path)
    facts.record("bw", "different", binary.parent.name, {}, binary.parent.parent,
        target="darwin-arm64", artifacts=["a" * 64])
    with pytest.raises(ValueError, match="Bitwarden CLI"):
        smoke.validate_bundled_bitwarden(resources, stamp, work, {})
    assert not (work / "bitwarden-probe" / "probe-ran").exists()
    binary.unlink()
    with pytest.raises(ValueError, match="Bitwarden CLI"):
        smoke.validate_bundled_bitwarden(resources, stamp, work, {})
