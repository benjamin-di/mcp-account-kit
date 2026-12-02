from __future__ import annotations

from pathlib import Path

import pytest

from mcp_account_kit.errors import ErrorCatalog, ServiceError
from mcp_account_kit.state import StateStore, iso

CATALOG = ErrorCatalog(
    next_step={
        "budget_exhausted": "Budget spent.",
        "rate_limited": "Paused.",
        "not_signed_in": "Sign in.",
        "upstream_error": "Retry.",
    },
    retryable=frozenset({"upstream_error"}),
    action={
        "budget_exhausted": "retry_later",
        "rate_limited": "retry_later",
        "not_signed_in": "human_account_check",
        "upstream_error": "retry_later",
    },
)


def test_iso_formats_utc() -> None:
    assert iso(None) is None
    assert iso(0.0) is None
    assert iso(1_700_000_000.0) == "2023-11-14T22:13:20+00:00"


def test_budget_exhaustion_and_utc_rollover(tmp_path: Path) -> None:
    now = [1_700_000_000.0]  # 2023-11-14T22:13:20Z
    store = StateStore(
        tmp_path,
        budget=2,
        error_factory=CATALOG.error,
        valid_codes=CATALOG.codes,
        service_name="Example",
        clock=lambda: now[0],
    )
    store.take()
    store.take()
    with pytest.raises(ServiceError) as exc_info:
        store.take()
    assert exc_info.value.code == "budget_exhausted"
    assert store.snapshot()["budget"]["used"] == 2

    # Advance past 00:00 UTC into 2023-11-15
    now[0] += 3 * 3600
    assert store.snapshot()["budget"]["used"] == 0
    store.take()
    assert store.snapshot()["budget"]["used"] == 1


def test_pushback_pause_breaker_and_retry_after(tmp_path: Path) -> None:
    now = [1_700_000_000.0]
    store = StateStore(
        tmp_path,
        budget=10,
        error_factory=CATALOG.error,
        valid_codes=CATALOG.codes,
        service_name="Example",
        clock=lambda: now[0],
        first_pause=300,
        block_pause=1800,
        pushback_memory=7200,
    )
    store.check_pause()

    # First pushback -> 300s (or Retry-After if larger up to block_pause)
    first = store.pause("http_429", retry_after=450)
    assert first == 450

    now[0] += 100
    with pytest.raises(ServiceError) as exc_info:
        store.check_pause()
    assert exc_info.value.code == "rate_limited"
    assert exc_info.value.retry_after_seconds == 350

    # Repeat pushback within pushback_memory -> escalates to block_pause (1800s)
    now[0] += 400
    store.check_pause()
    second = store.pause("http_429")
    assert second == 1800
    assert store.snapshot()["paused_until"] is not None

    # After pause expires
    now[0] += 1801
    store.check_pause()
    assert store.snapshot()["paused_until"] is None


def test_fail_succeed_clear_codes_and_snapshot(tmp_path: Path) -> None:
    now = [1_700_000_000.0]
    store = StateStore(
        tmp_path,
        budget=10,
        error_factory=CATALOG.error,
        valid_codes=CATALOG.codes,
        clock=lambda: now[0],
    )
    store.fail("get_items", "not_signed_in")
    now[0] += 5
    store.fail("get_profile", "upstream_error")
    last = store.snapshot()["last_error"]
    assert last is not None
    assert last["tool"] == "get_profile"
    assert last["code"] == "upstream_error"

    store.succeed("get_profile")
    last2 = store.snapshot()["last_error"]
    assert last2 is not None
    assert last2["tool"] == "get_items"

    store.clear_codes({"not_signed_in"})
    assert store.snapshot()["last_error"] is None
