"""Reusable pytest contract helpers for MCP account servers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .errors import VALID_PUBLIC_ACTIONS, ErrorCatalog, ServiceError

ROOT_SCHEMA_COMBINATORS: frozenset[str] = frozenset({"oneOf", "anyOf", "allOf", "not", "if"})


def assert_error_catalog_self_describing(catalog: ErrorCatalog) -> None:
    """Assert every code in ``catalog`` produces a valid, self-describing envelope that never leaks ``log_detail``."""
    assert catalog.next_step, "error catalog must define at least one code"
    sentinel = "INTERNAL_SECRET_LOG_DETAIL_SHOULD_NEVER_LEAK"
    for code in catalog.codes:
        step = catalog.next_step[code]
        assert isinstance(step, str) and step.strip(), f"error code {code!r} has empty next_step"
        action = catalog.action.get(code)
        assert action in VALID_PUBLIC_ACTIONS, f"error code {code!r} has invalid action {action!r}"

        err = ServiceError(catalog, code, log_detail=sentinel)
        payload = err.payload()
        assert set(payload) == {"code", "next_step", "retryable", "action"}, (
            f"unexpected payload keys for {code!r}: {sorted(payload)}"
        )
        assert payload["code"] == code
        assert isinstance(payload["next_step"], str) and payload["next_step"].strip()
        assert isinstance(payload["retryable"], bool)
        assert payload["action"] == action
        assert sentinel not in str(payload), f"log_detail leaked into payload for {code!r}"


def _tool_name(tool: Any) -> str:
    if isinstance(tool, Mapping):
        return str(tool.get("name") or "<unnamed>")
    return str(getattr(tool, "name", "<unnamed>"))


def _tool_schema(tool: Any) -> Mapping[str, Any]:
    if isinstance(tool, Mapping):
        schema = tool.get("inputSchema")
        if schema is None:
            schema = tool.get("parameters")
    else:
        schema = getattr(tool, "parameters", None)
        if schema is None:
            schema = getattr(tool, "inputSchema", None)
    if schema is None:
        return {}
    if not isinstance(schema, Mapping):
        raise AssertionError(f"tool {_tool_name(tool)!r} schema must be a mapping, got {type(schema).__name__}")
    return schema


def assert_no_root_schema_combinators(tools: Iterable[Any]) -> None:
    """Assert no MCP tool uses root-level JSON Schema combinators (``oneOf``, ``anyOf``, ``allOf``, ``not``, ``if``)."""
    violations: list[str] = []
    for tool in tools:
        schema = _tool_schema(tool)
        found = sorted(ROOT_SCHEMA_COMBINATORS.intersection(schema.keys()))
        if found:
            violations.append(f"{_tool_name(tool)}: {', '.join(found)}")
    assert not violations, "MCP tools must not use root schema combinators: " + "; ".join(violations)


def _annotation_value(annotations: Any, key: str) -> Any:
    if isinstance(annotations, Mapping):
        return annotations.get(key)
    return getattr(annotations, key, None)


def assert_tool_annotations_complete(tools: Iterable[Any]) -> None:
    """Assert every MCP tool declares ``title``, ``readOnlyHint``, and (for non-read tools) write hints."""
    violations: list[str] = []
    for tool in tools:
        name = _tool_name(tool)
        annotations = tool.get("annotations") if isinstance(tool, Mapping) else getattr(tool, "annotations", None)
        if annotations is None:
            violations.append(f"{name}: missing annotations")
            continue
        title = _annotation_value(annotations, "title")
        if not isinstance(title, str) or not title.strip():
            violations.append(f"{name}: missing non-empty title")
        read_only = _annotation_value(annotations, "readOnlyHint")
        if not isinstance(read_only, bool):
            violations.append(f"{name}: missing boolean readOnlyHint")
            continue
        if not read_only:
            destructive = _annotation_value(annotations, "destructiveHint")
            idempotent = _annotation_value(annotations, "idempotentHint")
            if not isinstance(destructive, bool):
                violations.append(f"{name}: non-read tool missing boolean destructiveHint")
            if not isinstance(idempotent, bool):
                violations.append(f"{name}: non-read tool missing boolean idempotentHint")
    assert not violations, "Incomplete MCP tool annotations: " + "; ".join(violations)
