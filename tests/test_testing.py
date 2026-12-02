from __future__ import annotations

from types import SimpleNamespace

import pytest

from mcp_account_kit.errors import ErrorCatalog
from mcp_account_kit.testing import (
    assert_error_catalog_self_describing,
    assert_no_root_schema_combinators,
    assert_tool_annotations_complete,
)


def test_assert_error_catalog_self_describing_passes() -> None:
    catalog = ErrorCatalog(
        next_step={
            "invalid_argument": "Fix the arguments.",
            "upstream_error": "Retry in a minute.",
        },
        retryable=frozenset({"upstream_error"}),
        action={
            "invalid_argument": "none",
            "upstream_error": "retry_later",
        },
    )
    assert_error_catalog_self_describing(catalog)


def test_assert_no_root_schema_combinators() -> None:
    good = [
        {"name": "get_items", "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
        SimpleNamespace(name="get_status", parameters={"type": "object", "properties": {}}),
    ]
    assert_no_root_schema_combinators(good)

    bad = [
        {"name": "bad_tool", "inputSchema": {"oneOf": [{"type": "object"}, {"type": "null"}]}},
    ]
    with pytest.raises(AssertionError, match="bad_tool: oneOf"):
        assert_no_root_schema_combinators(bad)


def test_assert_tool_annotations_complete() -> None:
    good = [
        {
            "name": "read_tool",
            "annotations": {"title": "Read Tool", "readOnlyHint": True},
        },
        SimpleNamespace(
            name="write_tool",
            annotations=SimpleNamespace(
                title="Write Tool",
                readOnlyHint=False,
                destructiveHint=False,
                idempotentHint=True,
            ),
        ),
    ]
    assert_tool_annotations_complete(good)

    missing_write_hints = [
        {
            "name": "incomplete_write",
            "annotations": {"title": "Write", "readOnlyHint": False},
        }
    ]
    with pytest.raises(AssertionError, match="destructiveHint"):
        assert_tool_annotations_complete(missing_write_hints)

    missing_title = [
        {
            "name": "no_title",
            "annotations": {"title": "", "readOnlyHint": True},
        }
    ]
    with pytest.raises(AssertionError, match="missing non-empty title"):
        assert_tool_annotations_complete(missing_title)
