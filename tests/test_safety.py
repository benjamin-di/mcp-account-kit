from __future__ import annotations

import pytest

from mcp_account_kit.safety import UrlNotAllowedError, check_allowed_url, lean_input_schema, strip_control_chars


def test_strip_control_chars_removes_ansi_and_controls_preserves_whitespace() -> None:
    raw = "Hello \x1b[31mred\x1b[0m\x1b]0;title\x07\x00\x07world\n\tline2\r\n\x7f\x9bclean"
    assert strip_control_chars(raw) == "Hello redworld\n\tline2\r\nclean"


def test_check_allowed_url_accepts_allowlisted_https() -> None:
    url = "https://api.example.com/v1/items?limit=10"
    assert (
        check_allowed_url(
            url,
            allowed_hosts=("api.example.com",),
            allowed_paths=("/v1/items",),
        )
        == url
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.example.com/v1/items",
        "https://evil.example.com/v1/items",
        "https://api.example.com/v1/admin",
        "https://user:pass@api.example.com/v1/items",
        "https://127.0.0.1/v1/items",
        "https://10.0.0.5/v1/items",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1/items",
        "https://[fc00::1]/v1/items",
    ],
)
def test_check_allowed_url_rejects_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(UrlNotAllowedError):
        check_allowed_url(
            bad_url,
            allowed_hosts=("api.example.com", "127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fc00::1"),
            allowed_paths=("/v1/items",),
        )


def test_lean_input_schema_strips_titles_and_nullable_default_branches() -> None:
    schema = {
        "title": "SearchArgs",
        "type": "object",
        "properties": {
            "query": {"title": "Query", "type": "string"},
            "cursor": {
                "title": "Cursor",
                "anyOf": [{"type": "string"}, {"type": "null"}],
                "default": None,
                "description": "Pagination cursor",
            },
        },
        "required": ["query"],
    }
    lean = lean_input_schema(schema)
    assert "title" not in lean
    assert "title" not in lean["properties"]["query"]
    assert lean["properties"]["cursor"] == {
        "type": "string",
        "description": "Pagination cursor",
    }
