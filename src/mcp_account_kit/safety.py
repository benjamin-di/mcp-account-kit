"""Runtime safety helpers for MCP servers: control-char sanitization, URL allowlisting, and lean tool schemas."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Mapping
from typing import Any
from urllib.parse import urlsplit

# Matches ANSI CSI, OSC, and 2-byte ESC sequences.
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
# Matches C0 (excluding \t, \n, \r), DEL (0x7f), and C1 (0x80-0x9f) control characters.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


class UrlNotAllowedError(ValueError):
    """Raised when a URL fails scheme, host, IP, or path allowlist validation."""


def strip_control_chars(text: str) -> str:
    """Strip ANSI escape sequences and C0/C1 control characters while preserving tabs and newlines."""
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", text))


def _is_forbidden_ip(host: str) -> bool:
    bare = host.strip("[]")
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def check_allowed_url(
    url: str,
    *,
    allowed_hosts: Collection[str],
    allowed_paths: Collection[str] | None = None,
    allowed_schemes: Collection[str] = ("https",),
) -> str:
    """Validate ``url`` against scheme, host, non-private IP, and optional path allowlists.

    Returns the validated URL string or raises ``UrlNotAllowedError``.
    """
    if not isinstance(url, str) or not url.strip():
        raise UrlNotAllowedError("URL must be a non-empty string")
    parts = urlsplit(url)
    schemes = {s.lower() for s in allowed_schemes}
    if parts.scheme.lower() not in schemes:
        raise UrlNotAllowedError(f"disallowed scheme: {parts.scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise UrlNotAllowedError("URL must not contain embedded credentials")
    host = (parts.hostname or "").lower()
    if not host:
        raise UrlNotAllowedError("URL is missing a host")
    if _is_forbidden_ip(host):
        raise UrlNotAllowedError(f"disallowed non-public IP address: {host!r}")
    hosts = {h.strip().lower() for h in allowed_hosts if h.strip()}
    if host not in hosts:
        raise UrlNotAllowedError(f"host not in allowlist: {host!r}")
    if allowed_paths is not None:
        path = parts.path or "/"
        if path not in allowed_paths:
            raise UrlNotAllowedError(f"path not in allowlist: {path!r}")
    return url


def _simplify_node(node: Any) -> Any:
    if isinstance(node, list):
        return [_simplify_node(item) for item in node]
    if not isinstance(node, Mapping):
        return node
    out: dict[str, Any] = {}
    for key, value in node.items():
        if key == "title":
            continue
        out[key] = _simplify_node(value)
    # Collapse simple nullable union `anyOf: [{...}, {"type": "null"}]` when default is None.
    any_of = out.get("anyOf")
    if (
        isinstance(any_of, list)
        and len(any_of) == 2
        and out.get("default", ...) is None
        and any(isinstance(b, Mapping) and b == {"type": "null"} for b in any_of)
    ):
        non_null = [b for b in any_of if not (isinstance(b, Mapping) and b == {"type": "null"})]
        if len(non_null) == 1 and isinstance(non_null[0], Mapping):
            out.pop("anyOf")
            out.pop("default", None)
            for k, v in non_null[0].items():
                out.setdefault(k, v)
    return out


def lean_input_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Strip redundant ``title`` fields and nullable ``default: null`` union branches from a JSON Schema."""
    result = _simplify_node(schema)
    return dict(result) if isinstance(result, Mapping) else {}
