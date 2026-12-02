"""Bearer authentication for streamable HTTP transport.

Over HTTP the tool surface requires a bearer token environment variable (comma-separated tokens for zero-downtime
rotation, each meeting a configurable minimum length). The server refuses to serve HTTP without one.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

BEARER_CLIENT = "bearer"


class AuthConfigError(Exception):
    """Missing or weak bearer for HTTP transport; raised at startup only."""


def bearer_tokens(
    env: Mapping[str, str] | None = None,
    *,
    env_var: str = "MCP_BEARER_TOKEN",
) -> list[str]:
    """Parse comma-separated bearer tokens from ``env[env_var]``."""
    source = os.environ if env is None else env
    raw = source.get(env_var) or ""
    return [token for token in (part.strip() for part in raw.split(",")) if token]


def static_verifier(tokens: list[str]) -> Any:
    """Build a FastMCP ``StaticTokenVerifier`` for the given tokens, or ``None`` if empty."""
    if not tokens:
        return None
    from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

    return StaticTokenVerifier(tokens={token: {"client_id": BEARER_CLIENT, "scopes": []} for token in tokens})


def require_bearer(
    env: Mapping[str, str] | None = None,
    *,
    env_var: str = "MCP_BEARER_TOKEN",
    min_length: int = 32,
) -> Any:
    """Validate bearer tokens and return a FastMCP ``StaticTokenVerifier`` or raise ``AuthConfigError``."""
    tokens = bearer_tokens(env, env_var=env_var)
    if any(len(token) < min_length for token in tokens):
        raise AuthConfigError(f"every {env_var} must be at least {min_length} characters")
    verifier = static_verifier(tokens)
    if verifier is None:
        raise AuthConfigError(f"{env_var} is not set: refusing to serve HTTP without a bearer")
    return verifier
