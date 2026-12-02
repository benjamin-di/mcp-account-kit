"""Installed application artifact identity, read locally without runtime overrides."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from uuid import uuid4

_REVISION_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


@dataclass(frozen=True)
class BuildIdentity:
    service: str
    version: str
    source_revision: str


_INSTANCE = uuid4().hex


def _after_fork() -> None:
    global _INSTANCE
    _INSTANCE = uuid4().hex


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _source_development(package_name: str) -> bool:
    try:
        installed = distribution(package_name)
    except PackageNotFoundError:
        return True
    try:
        direct = json.loads(installed.read_text("direct_url.json") or "{}")
    except (TypeError, ValueError):
        return False
    return (
        isinstance(direct, dict)
        and isinstance(direct.get("dir_info"), dict)
        and direct["dir_info"].get("editable") is True
    )


def load_build_identity(
    package_name: str,
    version: str,
    package_file: str | Path,
    *,
    path: Path | None = None,
) -> BuildIdentity:
    """Load and validate embedded ``build_identity.json``, falling back to ``unknown`` only in editable dev."""
    artifact = path if path is not None else Path(package_file).with_name("build_identity.json")
    try:
        data = json.loads(artifact.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if not _source_development(package_name):
            raise ValueError("Missing embedded application build identity in installed package") from None
        return BuildIdentity(package_name, version, "unknown")
    except ValueError as exc:
        raise ValueError("Invalid embedded application build identity") from exc
    if (
        not isinstance(data, dict)
        or set(data) != {"service", "version", "source_revision"}
        or any(not isinstance(value, str) for value in data.values())
        or data["service"] != package_name
        or data["version"] != version
        or not _REVISION_RE.fullmatch(data["source_revision"])
    ):
        raise ValueError("Invalid embedded application build identity")
    return BuildIdentity(
        service=data["service"],
        version=data["version"],
        source_revision=data["source_revision"],
    )


def log_context(identity: BuildIdentity) -> dict[str, str]:
    """Return structured log context fields including a fork-safe process ``instance`` identifier."""
    return {
        "service": identity.service,
        "version": identity.version,
        "source_revision": identity.source_revision,
        "instance": _INSTANCE,
    }


@dataclass(frozen=True)
class BuildIdentityHandle:
    """Convenience handle binding a loaded ``BuildIdentity`` to its fork-safe log context."""

    identity: BuildIdentity

    @classmethod
    def load(
        cls,
        package_name: str,
        version: str,
        package_file: str | Path,
        *,
        path: Path | None = None,
    ) -> BuildIdentityHandle:
        return cls(load_build_identity(package_name, version, package_file, path=path))

    def log_context(self) -> dict[str, str]:
        return log_context(self.identity)


def embed_build_identity(
    target_path: Path,
    *,
    service: str,
    version: str,
    source_revision: str,
) -> Path:
    """Validate and write ``build_identity.json`` to ``target_path``."""
    clean_service = service.strip()
    clean_version = version.strip().removeprefix("v")
    clean_revision = source_revision.strip().lower()
    if not clean_service:
        raise ValueError("service must be a non-empty string")
    if not clean_version:
        raise ValueError("version must be a non-empty string")
    if not _REVISION_RE.fullmatch(clean_revision):
        raise ValueError("source_revision must be a full 40- or 64-character hexadecimal revision")
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"service": clean_service, "version": clean_version, "source_revision": clean_revision}) + "\n",
        encoding="utf-8",
    )
    return target


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mcp_account_kit.build_identity",
        description="Embed validated build_identity.json into a package before building.",
    )
    parser.add_argument("target_path", type=Path, help="Destination path for build_identity.json")
    parser.add_argument("--service", required=True, help="Package / service name")
    parser.add_argument("--version", required=True, help="Package version (optional leading 'v' is stripped)")
    parser.add_argument("--source-revision", required=True, help="40- or 64-char hex commit hash")
    args = parser.parse_args(argv)
    embed_build_identity(
        args.target_path,
        service=args.service,
        version=args.version,
        source_revision=args.source_revision,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli(sys.argv[1:]))
