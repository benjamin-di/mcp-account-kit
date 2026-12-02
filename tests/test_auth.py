from __future__ import annotations

import pytest

from mcp_account_kit.auth import BEARER_CLIENT, AuthConfigError, bearer_tokens, require_bearer, static_verifier


def test_bearer_tokens_parses_comma_separated_and_strips() -> None:
    env = {"MCP_BEARER_TOKEN": " tok-one-1234567890 , , tok-two-1234567890 "}
    assert bearer_tokens(env) == ["tok-one-1234567890", "tok-two-1234567890"]


def test_bearer_tokens_custom_env_var() -> None:
    env = {"CUSTOM_TOKEN": "alpha-123456789012"}
    assert bearer_tokens(env, env_var="CUSTOM_TOKEN") == ["alpha-123456789012"]
    assert bearer_tokens({}, env_var="CUSTOM_TOKEN") == []


def test_static_verifier_none_when_empty() -> None:
    assert static_verifier([]) is None


def test_require_bearer_missing_raises() -> None:
    with pytest.raises(AuthConfigError, match="MCP_BEARER_TOKEN is not set"):
        require_bearer({})


def test_require_bearer_short_token_raises() -> None:
    with pytest.raises(AuthConfigError, match="at least 32 characters"):
        require_bearer({"MCP_BEARER_TOKEN": "a" * 31})

    with pytest.raises(AuthConfigError, match="at least 16 characters"):
        require_bearer({"MCP_BEARER_TOKEN": "too-short"}, min_length=16)


def test_require_bearer_rotated_tokens_all_accepted() -> None:
    tok1 = "a" * 32
    tok2 = "b" * 32
    verifier = require_bearer({"MCP_BEARER_TOKEN": f"{tok1}, {tok2}"}, min_length=32)
    assert verifier is not None
    assert set(verifier.tokens) == {tok1, tok2}
    assert verifier.tokens[tok1]["client_id"] == BEARER_CLIENT
    assert verifier.tokens[tok2]["client_id"] == BEARER_CLIENT
