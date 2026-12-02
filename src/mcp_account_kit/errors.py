"""Closed public error taxonomy for MCP account servers.

Tools report ``{"code", "next_step", "retryable", "action"}`` (plus optional ``retry_after_seconds``) and nothing
else. Internal ``log_detail`` strings and raw exception text never reach a tool result.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

PublicErrorAction = Literal[
    "retry_later",
    "renewal_pending",
    "recovery_pending",
    "human_account_check",
    "repair_local_infrastructure",
    "none",
]

VALID_PUBLIC_ACTIONS: frozenset[str] = frozenset(
    {
        "retry_later",
        "renewal_pending",
        "recovery_pending",
        "human_account_check",
        "repair_local_infrastructure",
        "none",
    }
)


@dataclass(frozen=True)
class ErrorCatalog:
    """Validated closed error catalog for a provider MCP server."""

    next_step: Mapping[str, str]
    retryable: frozenset[str]
    action: Mapping[str, PublicErrorAction]
    detail_codes: frozenset[str] = frozenset({"invalid_argument", "rejected"})

    def __post_init__(self) -> None:
        if not self.next_step:
            raise ValueError("ErrorCatalog.next_step must not be empty")
        codes = frozenset(self.next_step)
        for code, step in self.next_step.items():
            if not isinstance(code, str) or not code.strip():
                raise ValueError(f"ErrorCatalog code must be a non-empty string: {code!r}")
            if not isinstance(step, str) or not step.strip():
                raise ValueError(f"ErrorCatalog code {code!r} must have a non-empty next_step")
        unknown_retryable = self.retryable - codes
        if unknown_retryable:
            raise ValueError(f"ErrorCatalog.retryable contains unknown codes: {sorted(unknown_retryable)}")
        unknown_action = frozenset(self.action) - codes
        if unknown_action:
            raise ValueError(f"ErrorCatalog.action contains unknown codes: {sorted(unknown_action)}")
        for code in codes:
            if code not in self.action:
                raise ValueError(f"ErrorCatalog code {code!r} is missing an action")
            act = self.action[code]
            if act not in VALID_PUBLIC_ACTIONS:
                raise ValueError(f"ErrorCatalog code {code!r} has invalid action {act!r}")

    @property
    def codes(self) -> frozenset[str]:
        """All valid error codes defined by this catalog."""
        return frozenset(self.next_step)

    def error(
        self,
        code: str,
        detail: str | None = None,
        *,
        log_detail: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> ServiceError:
        """Create a ``ServiceError`` bound to this catalog."""
        return ServiceError(
            self,
            code,
            detail,
            log_detail=log_detail,
            retry_after_seconds=retry_after_seconds,
        )

    def invalid(self, detail: str) -> ServiceError:
        """Create an ``invalid_argument`` ``ServiceError`` with user-facing detail."""
        return self.error("invalid_argument", detail)


class ServiceError(Exception):
    """A classified failure. ``log_detail`` is for logs only and must never leak into ``payload()``."""

    def __init__(
        self,
        catalog: ErrorCatalog,
        code: str,
        detail: str | None = None,
        *,
        log_detail: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        if code not in catalog.next_step:
            raise ValueError(f"unknown error code {code!r}")
        super().__init__(code)
        self.catalog = catalog
        self.code = code
        self.detail = detail
        self.log_detail = log_detail
        self.retry_after_seconds = retry_after_seconds

    def payload(self) -> dict[str, Any]:
        """Return the closed public error envelope without leaking ``log_detail``."""
        next_step = self.catalog.next_step[self.code]
        if self.code in self.catalog.detail_codes and self.detail:
            next_step = f"{self.detail}. {next_step}"
        out: dict[str, Any] = {
            "code": self.code,
            "next_step": next_step,
            "retryable": self.code in self.catalog.retryable,
            "action": self.catalog.action[self.code],
        }
        if self.retry_after_seconds is not None:
            out["retry_after_seconds"] = self.retry_after_seconds
        return out
