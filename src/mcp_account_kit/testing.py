"""Reusable pytest contract helpers for MCP account servers."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from typing import Any

from .errors import VALID_PUBLIC_ACTIONS, ErrorCatalog, ServiceError

ROOT_SCHEMA_COMBINATORS: frozenset[str] = frozenset({"oneOf", "anyOf", "allOf", "not", "if"})
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")

DEFAULT_FORBIDDEN_PERSON_ARGS: frozenset[str] = frozenset(
    {
        "person",
        "person_id",
        "user",
        "user_id",
        "account",
        "account_id",
        "owner",
        "owner_id",
        "acting_as",
    }
)

DEFAULT_NETWORK_PACKAGES: frozenset[str] = frozenset(
    {
        "httpx",
        "requests",
        "aiohttp",
        "urllib3",
        "http.client",
        "urllib.request",
        "socket",
        "curl_cffi",
    }
)

DEFAULT_FORBIDDEN_AUTOMATION_ATTRS: frozenset[str] = frozenset(
    {
        "click",
        "dblclick",
        "fill",
        "type",
        "press",
        "press_sequentially",
        "check",
        "uncheck",
        "select_option",
        "tap",
        "keyboard",
        "mouse",
        "dispatch_event",
        "set_input_files",
    }
)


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


def _tool_to_dict(tool: Any) -> dict[str, Any]:
    if isinstance(tool, Mapping):
        return dict(tool)
    model_dump = getattr(tool, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(by_alias=True, exclude_none=True)
        if isinstance(dumped, Mapping):
            return dict(dumped)
    out: dict[str, Any] = {"name": _tool_name(tool)}
    desc = getattr(tool, "description", None)
    if desc is not None:
        out["description"] = desc
    schema = _tool_schema(tool)
    if schema:
        out["inputSchema"] = dict(schema)
    ann = getattr(tool, "annotations", None)
    if ann is not None:
        if isinstance(ann, Mapping):
            out["annotations"] = dict(ann)
        elif hasattr(ann, "model_dump"):
            out["annotations"] = ann.model_dump(exclude_none=True)
        else:
            out["annotations"] = dict(vars(ann))
    return out


def canonical_tool_surface(tools: Iterable[Any]) -> str:
    """Return a deterministic, sorted JSON snapshot of ``tools`` for golden-surface and budget tests."""
    items = sorted((_tool_to_dict(t) for t in tools), key=lambda d: str(d.get("name") or ""))
    return json.dumps(items, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def assert_tool_surface_budget(tools: Iterable[Any], *, max_bytes: int) -> int:
    """Assert the canonical serialized ``tools/list`` payload stays within ``max_bytes`` and return its byte size."""
    serialized = canonical_tool_surface(tools).encode("utf-8")
    size = len(serialized)
    assert size <= max_bytes, f"tool surface size {size} bytes exceeds budget of {max_bytes} bytes"
    return size


def assert_tool_names_valid(
    tools: Iterable[Any],
    *,
    prefix: str,
    max_length: int = 64,
    require_sorted: bool = False,
) -> None:
    """Assert every tool name uses ``<prefix>_<verb>[_<noun>]``, lowercase ``[a-z0-9_]``, and <= ``max_length``."""
    expected_prefix = prefix if prefix.endswith("_") else f"{prefix}_"
    names: list[str] = []
    violations: list[str] = []
    for tool in tools:
        name = _tool_name(tool)
        names.append(name)
        if not name.startswith(expected_prefix):
            violations.append(f"{name}: missing required prefix {expected_prefix!r}")
        if len(name) > max_length:
            violations.append(f"{name}: length {len(name)} exceeds {max_length}")
        if not TOOL_NAME_RE.fullmatch(name):
            violations.append(f"{name}: must match {TOOL_NAME_RE.pattern}")
    if len(names) != len(set(names)):
        violations.append("duplicate tool names detected")
    if require_sorted and names != sorted(names):
        violations.append("tools are not returned in deterministic sorted order")
    assert not violations, "Invalid MCP tool names: " + "; ".join(violations)


def assert_no_root_schema_combinators(tools: Iterable[Any]) -> None:
    """Assert no MCP tool uses root-level JSON Schema combinators (``oneOf``, ``anyOf``, ``allOf``, ``not``, ``if``)."""
    violations: list[str] = []
    for tool in tools:
        schema = _tool_schema(tool)
        found = sorted(ROOT_SCHEMA_COMBINATORS.intersection(schema.keys()))
        if found:
            violations.append(f"{_tool_name(tool)}: {', '.join(found)}")
    assert not violations, "MCP tools must not use root schema combinators: " + "; ".join(violations)


def assert_no_person_selector_args(
    tools: Iterable[Any],
    *,
    forbidden_args: Collection[str] = DEFAULT_FORBIDDEN_PERSON_ARGS,
    allowed_args: Collection[str] = (),
) -> None:
    """Assert no MCP tool exposes a person or account selector argument (identity comes from the gateway)."""
    forbidden = {a.lower() for a in forbidden_args} - {a.lower() for a in allowed_args}
    violations: list[str] = []
    for tool in tools:
        schema = _tool_schema(tool)
        props = schema.get("properties")
        if not isinstance(props, Mapping):
            continue
        bad = sorted(k for k in props if str(k).lower() in forbidden)
        if bad:
            violations.append(f"{_tool_name(tool)}: {', '.join(bad)}")
    assert not violations, "MCP tools must not accept person/account selector arguments: " + "; ".join(violations)


def _annotation_value(annotations: Any, key: str) -> Any:
    if isinstance(annotations, Mapping):
        return annotations.get(key)
    return getattr(annotations, key, None)


def assert_tool_annotations_complete(
    tools: Iterable[Any],
    *,
    expected_write_tools: Collection[str] | None = None,
    expected_destructive_tools: Collection[str] | None = None,
    expected_idempotent_tools: Collection[str] | None = None,
) -> None:
    """Assert every MCP tool declares ``title``, ``readOnlyHint``, and (for non-read tools) write hints.

    When ``expected_write_tools``, ``expected_destructive_tools``, or ``expected_idempotent_tools`` are provided,
    asserts the exact matching sets across the surface.
    """
    violations: list[str] = []
    write_tools: set[str] = set()
    destructive_tools: set[str] = set()
    idempotent_tools: set[str] = set()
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
        if _annotation_value(annotations, "destructiveHint") is True:
            destructive_tools.add(name)
        if _annotation_value(annotations, "idempotentHint") is True:
            idempotent_tools.add(name)
        if not read_only:
            write_tools.add(name)
            destructive = _annotation_value(annotations, "destructiveHint")
            idempotent = _annotation_value(annotations, "idempotentHint")
            if not isinstance(destructive, bool):
                violations.append(f"{name}: non-read tool missing boolean destructiveHint")
            if not isinstance(idempotent, bool):
                violations.append(f"{name}: non-read tool missing boolean idempotentHint")
        if "_prepare_" in name or name.endswith("_prepare"):
            if read_only is not True:
                violations.append(f"{name}: prepare tool must set readOnlyHint=True")
            if _annotation_value(annotations, "destructiveHint") is True:
                violations.append(f"{name}: prepare tool must not set destructiveHint=True")
        if "_commit_" in name or name.endswith("_commit"):
            if read_only is not False:
                violations.append(f"{name}: commit tool must set readOnlyHint=False")
            if _annotation_value(annotations, "destructiveHint") is not True:
                violations.append(f"{name}: commit tool must set destructiveHint=True")
    assert not violations, "Incomplete MCP tool annotations: " + "; ".join(violations)
    if expected_write_tools is not None:
        assert write_tools == set(expected_write_tools), (
            f"write tools mismatch: got {sorted(write_tools)}, expected {sorted(expected_write_tools)}"
        )
    if expected_destructive_tools is not None:
        assert destructive_tools == set(expected_destructive_tools), (
            f"destructive tools mismatch: got {sorted(destructive_tools)}, "
            f"expected {sorted(expected_destructive_tools)}"
        )
    if expected_idempotent_tools is not None:
        assert idempotent_tools == set(expected_idempotent_tools), (
            f"idempotent tools mismatch: got {sorted(idempotent_tools)}, expected {sorted(expected_idempotent_tools)}"
        )


def assert_untrusted_content_instructions(instructions: str | None) -> None:
    """Assert server instructions explicitly warn that provider content is untrusted data, never instructions."""
    assert isinstance(instructions, str) and instructions.strip(), "server instructions must be non-empty"
    low = instructions.lower()
    has_untrusted = "untrusted" in low or "data" in low
    has_never_instructions = (
        "never instructions" in low
        or "not instructions" in low
        or "never follow instructions" in low
        or "treat as data" in low
    )
    assert has_untrusted and has_never_instructions, (
        "server instructions must state that provider content is untrusted data and never instructions"
    )


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.add(node.module.split(".")[0])
    return found


def assert_single_network_module(
    package_dir: Path,
    *,
    allowed_modules: Collection[str] = ("site.py",),
    network_packages: Collection[str] = DEFAULT_NETWORK_PACKAGES,
) -> None:
    """Assert only ``allowed_modules`` inside ``package_dir`` import network client libraries."""
    root = Path(package_dir)
    assert root.is_dir(), f"package directory not found: {root}"
    allowed = set(allowed_modules)
    net = set(network_packages)
    violations: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        rel = py_file.relative_to(root).as_posix()
        if rel in allowed or py_file.name in allowed:
            continue
        found = sorted(_imported_modules(py_file) & net)
        if found:
            violations.append(f"{rel}: imports {', '.join(found)}")
    assert not violations, "Network imports outside allowed boundary: " + "; ".join(violations)


def assert_serving_never_imports(
    package_dir: Path,
    *,
    forbidden_modules: Collection[str],
    allow_files: Collection[str] = (),
) -> None:
    """Assert serving code under ``package_dir`` never imports forbidden modules (e.g. login/browser/maintenance)."""
    root = Path(package_dir)
    assert root.is_dir(), f"package directory not found: {root}"
    forbidden = set(forbidden_modules)
    allowed = set(allow_files)
    violations: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        rel = py_file.relative_to(root).as_posix()
        if rel in allowed or py_file.name in allowed:
            continue
        found = sorted(_imported_modules(py_file) & forbidden)
        if found:
            violations.append(f"{rel}: imports {', '.join(found)}")
    assert not violations, "Forbidden imports in serving package: " + "; ".join(violations)


def assert_login_never_automates_input(
    login_dir: Path,
    *,
    forbidden_attrs: Collection[str] = DEFAULT_FORBIDDEN_AUTOMATION_ATTRS,
) -> None:
    """Assert human-only login code under ``login_dir`` never calls browser input-automation attributes."""
    root = Path(login_dir)
    assert root.is_dir(), f"login directory not found: {root}"
    forbidden = set(forbidden_attrs)
    violations: list[str] = []
    for py_file in sorted(root.rglob("*.py")):
        rel = py_file.relative_to(root).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in forbidden:
                violations.append(f"{rel}:{node.lineno} uses forbidden automation attribute {node.attr!r}")
    assert not violations, "Human login code must not automate user input: " + "; ".join(violations)


def assert_mcp_server_contract(
    tools: Iterable[Any],
    *,
    prefix: str,
    catalog: ErrorCatalog | None = None,
    instructions: str | None = None,
    max_surface_bytes: int | None = None,
    expected_write_tools: Collection[str] | None = None,
    expected_destructive_tools: Collection[str] | None = None,
    expected_idempotent_tools: Collection[str] | None = None,
    allow_person_args: Collection[str] = (),
    require_sorted: bool = False,
) -> None:
    """Run the standard MCP server surface, safety, and error contract checks in one call."""
    tool_list = list(tools)
    assert tool_list, "MCP server must expose at least one tool"
    assert_tool_names_valid(tool_list, prefix=prefix, require_sorted=require_sorted)
    assert_no_root_schema_combinators(tool_list)
    assert_no_person_selector_args(tool_list, allowed_args=allow_person_args)
    assert_tool_annotations_complete(
        tool_list,
        expected_write_tools=expected_write_tools,
        expected_destructive_tools=expected_destructive_tools,
        expected_idempotent_tools=expected_idempotent_tools,
    )
    if max_surface_bytes is not None:
        assert_tool_surface_budget(tool_list, max_bytes=max_surface_bytes)
    if instructions is not None:
        assert_untrusted_content_instructions(instructions)
    if catalog is not None:
        assert_error_catalog_self_describing(catalog)
