from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_account_kit.build_identity import (
    BuildIdentity,
    BuildIdentityHandle,
    _cli,
    embed_build_identity,
    load_build_identity,
    log_context,
)

VALID_SHA = "a" * 40


def test_embed_and_load_build_identity(tmp_path: Path) -> None:
    target = tmp_path / "pkg" / "build_identity.json"
    written = embed_build_identity(target, service="example-mcp", version="v1.2.3", source_revision=VALID_SHA.upper())
    assert written == target

    identity = load_build_identity("example-mcp", "1.2.3", target, path=target)
    assert identity == BuildIdentity(service="example-mcp", version="1.2.3", source_revision=VALID_SHA)

    ctx = log_context(identity)
    assert ctx["service"] == "example-mcp"
    assert ctx["version"] == "1.2.3"
    assert ctx["source_revision"] == VALID_SHA
    assert len(ctx["instance"]) == 32


def test_load_editable_fallback_for_uninstalled_package(tmp_path: Path) -> None:
    fake_init = tmp_path / "__init__.py"
    fake_init.write_text("", encoding="utf-8")
    handle = BuildIdentityHandle.load("nonexistent-dev-pkg-xyz", "0.1.0", fake_init)
    assert handle.identity == BuildIdentity("nonexistent-dev-pkg-xyz", "0.1.0", "unknown")
    assert handle.log_context()["service"] == "nonexistent-dev-pkg-xyz"


def test_load_rejects_invalid_embedded_json(tmp_path: Path) -> None:
    target = tmp_path / "build_identity.json"
    target.write_text(
        json.dumps({"service": "example-mcp", "version": "1.2.3", "source_revision": "short"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid embedded application build identity"):
        load_build_identity("example-mcp", "1.2.3", target, path=target)


def test_embed_cli_and_validation(tmp_path: Path) -> None:
    target = tmp_path / "build_identity.json"
    rc = _cli([str(target), "--service", "example-mcp", "--version", "0.2.0", "--source-revision", "b" * 64])
    assert rc == 0
    identity = load_build_identity("example-mcp", "0.2.0", target, path=target)
    assert identity.source_revision == "b" * 64

    with pytest.raises(ValueError, match="40- or 64-character"):
        embed_build_identity(target, service="example-mcp", version="0.2.0", source_revision="not-hex")


def test_after_fork_rotates_instance_uuid_and_non_editable_missing_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import mcp_account_kit.build_identity as bi

    ident = BuildIdentity("example-mcp", "0.1.0", VALID_SHA)
    before = log_context(ident)["instance"]
    bi._after_fork()
    after = log_context(ident)["instance"]
    assert before != after

    monkeypatch.setattr(bi, "_source_development", lambda _pkg: False)
    with pytest.raises(ValueError, match="Missing embedded application build identity"):
        load_build_identity("example-mcp", "0.1.0", tmp_path / "__init__.py")
