from __future__ import annotations

import pytest

from mcp_account_kit.errors import ErrorCatalog, ServiceError


def _sample_catalog() -> ErrorCatalog:
    return ErrorCatalog(
        next_step={
            "invalid_argument": "Fix the arguments and call again.",
            "rejected": "Provider rejected the request.",
            "rate_limited": "Wait until the pause ends.",
            "upstream_error": "Retry once in a minute.",
            "not_signed_in": "Call connect to sign in.",
        },
        retryable=frozenset({"upstream_error"}),
        action={
            "invalid_argument": "none",
            "rejected": "none",
            "rate_limited": "retry_later",
            "upstream_error": "retry_later",
            "not_signed_in": "human_account_check",
        },
    )


def test_catalog_rejects_empty_next_step() -> None:
    with pytest.raises(ValueError, match="non-empty next_step"):
        ErrorCatalog(
            next_step={"bad": "   "},
            retryable=frozenset(),
            action={"bad": "none"},
        )


def test_catalog_rejects_missing_or_invalid_action() -> None:
    with pytest.raises(ValueError, match="missing an action"):
        ErrorCatalog(
            next_step={"a": "Do A."},
            retryable=frozenset(),
            action={},
        )

    with pytest.raises(ValueError, match="invalid action"):
        ErrorCatalog(
            next_step={"a": "Do A."},
            retryable=frozenset(),
            action={"a": "bogus"},  # type: ignore[dict-item]
        )


def test_catalog_rejects_unknown_retryable_code() -> None:
    with pytest.raises(ValueError, match="unknown codes"):
        ErrorCatalog(
            next_step={"a": "Do A."},
            retryable=frozenset({"missing"}),
            action={"a": "none"},
        )


def test_service_error_payload_never_leaks_log_detail() -> None:
    catalog = _sample_catalog()
    err = catalog.error(
        "rate_limited",
        detail="should not appear for rate_limited",
        log_detail="SECRET_TOKEN_XYZ_123",
        retry_after_seconds=42,
    )
    payload = err.payload()
    assert payload == {
        "code": "rate_limited",
        "next_step": "Wait until the pause ends.",
        "retryable": False,
        "action": "retry_later",
        "retry_after_seconds": 42,
    }
    assert "SECRET_TOKEN_XYZ_123" not in str(payload)
    assert "should not appear" not in payload["next_step"]


def test_service_error_detail_included_for_detail_codes() -> None:
    catalog = _sample_catalog()
    err = catalog.invalid("limit must be positive")
    payload = err.payload()
    assert payload["next_step"] == "limit must be positive. Fix the arguments and call again."
    assert payload["action"] == "none"
    assert payload["retryable"] is False


def test_service_error_unknown_code_raises() -> None:
    catalog = _sample_catalog()
    with pytest.raises(ValueError, match="unknown error code"):
        ServiceError(catalog, "does_not_exist")
