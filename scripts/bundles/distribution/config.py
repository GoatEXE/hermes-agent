"""Admitted GitHub distribution inputs; no dependency acquisition or user state."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re


def validate_config(config: dict) -> dict:
    fields = {"schemaVersion", "type", "repository", "channel", "requireSignatures", "identity", "isolation"}
    if not isinstance(config, dict) or set(config) != fields:
        raise ValueError("invalid distribution fields")
    if config["schemaVersion"] != 1 or config["type"] != "github-releases" or type(config["requireSignatures"]) is not bool:
        raise ValueError("invalid distribution policy")
    patterns = {
        "repository": r"[A-Za-z0-9][A-Za-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9_.-]*",
        "channel": r"[a-z][a-z0-9-]{0,31}",
    }
    identity_patterns = {
        "appId": r"[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*){2,}",
        "displayName": r"[A-Za-z][A-Za-z0-9 _-]{2,79}",
        "appNamePascal": r"[A-Za-z][A-Za-z0-9]{2,49}",
        "artifactNamePascal": r"[A-Za-z][A-Za-z0-9]{2,49}",
        "windowsExecutableName": r"[A-Za-z][A-Za-z0-9-]{2,49}",
        "cliName": r"[a-z][a-z0-9-]{2,49}",
    }
    identity = config["identity"]
    if not isinstance(identity, dict) or set(identity) != set(identity_patterns):
        raise ValueError("invalid distribution identity")
    for values, checks in ((config, patterns), (identity, identity_patterns)):
        for key, pattern in checks.items():
            if not isinstance(values[key], str) or not re.fullmatch(pattern, values[key]):
                raise ValueError(f"invalid distribution {key}")
    isolation = config["isolation"]
    if (not isinstance(isolation, dict) or set(isolation) != {"dataDirSuffix"}
            or not isinstance(isolation["dataDirSuffix"], str)
            or not re.fullmatch(r"-[a-z][a-z0-9-]{2,49}", isolation["dataDirSuffix"])):
        raise ValueError("invalid distribution isolation")
    return config


def bundle_environment(config: dict) -> dict[str, str | None]:
    return {"HERMES_HOME": None, "HERMES_SHARED_AUTH_DIR": None,
            "HERMES_DESKTOP_USER_DATA_DIR": None,
            "HERMES_DATA_DIR_SUFFIX": config["isolation"]["dataDirSuffix"]}


def load_distribution(path: Path) -> dict:
    path = path.resolve()
    body = path.read_bytes()
    config = validate_config(json.loads(body))
    return {"path": str(path), "sha256": hashlib.sha256(body).hexdigest(), "config": config}


def validate_custody(distribution: dict) -> None:
    if load_distribution(Path(distribution["path"])) != distribution:
        raise ValueError("distribution config changed; prepare again")


def distribution_version(tag: str | None, channel: str) -> str:
    escaped = re.escape(channel)
    if not tag or not re.fullmatch(rf"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-{escaped}\.[1-9]\d*", tag):
        raise ValueError("distribution tag must be vX.Y.Z-<channel>.N")
    return tag[1:]


def validate_request(request) -> None:
    validate_custody(request.distribution)
    config = request.distribution["config"]
    version = distribution_version(request.tag, config["channel"])
    if (request.variant != "bundled" or request.channel_request is not None
            or request.version != version or request.bundle_env != bundle_environment(config)
            or not re.fullmatch(r"[a-f0-9]{40}", request.commit)):
        raise ValueError("distribution request conflicts with admitted identity")


def create_request(cls, source: Path, *, tag: str | None, commit: str | None, variant: str,
                   work: Path, cache: Path, bundle_env: dict, distribution_config: Path):
    distribution = load_distribution(distribution_config)
    config = distribution["config"]
    if variant != "bundled" or not commit or not tag or bundle_env:
        raise ValueError("distribution builds require bundled, explicit commit and tag, and no bundle-env override")
    version = distribution_version(tag, config["channel"])
    base = cls.create(source, tag=None, commit=commit, variant=variant, work=work, cache=cache, bundle_env={})
    return replace(base, tag=tag, version=version, distribution=distribution, bundle_env=bundle_environment(config))
