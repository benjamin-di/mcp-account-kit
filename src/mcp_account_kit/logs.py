"""JSON-lines stderr logging and per-tool call middleware.

Stdout is reserved for MCP stdio transport. Logs carry tool name, outcome, duration, and hashed person id — never
tool arguments, cookies, tokens, or provider response bodies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, NoReturn

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware

ContextFn = Callable[[], Mapping[str, Any]]


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects merged with optional runtime context."""

    def __init__(self, context_fn: ContextFn | None = None) -> None:
        super().__init__()
        self._context_fn = context_fn

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "component": record.name,
            "msg": record.getMessage(),
        }
        if self._context_fn is not None:
            payload.update(self._context_fn())
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def person_tag(person_id: str) -> str:
    """Return a short non-reversible SHA-256 prefix for logging a person identifier safely."""
    return hashlib.sha256(person_id.encode("utf-8")).hexdigest()[:12]


def setup(
    *,
    context_fn: ContextFn | None = None,
    default_level: str = "INFO",
    quiet_loggers: tuple[str, ...] = ("uvicorn.access", "httpx", "httpcore"),
) -> None:
    """Configure root stderr JSONL logging and quiet noisy transport loggers."""
    level = os.environ.get("LOG_LEVEL", default_level).strip().upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        level = default_level
    formatter = JsonFormatter(context_fn)
    root = logging.getLogger()
    if not root.handlers:
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)
    else:
        for existing in root.handlers:
            existing.setFormatter(formatter)
    root.setLevel(level)
    for quiet in quiet_loggers:
        logging.getLogger(quiet).setLevel(logging.WARNING)


def diagnostic(component: str, message: str, *, context_fn: ContextFn | None = None) -> None:
    """Write a single JSONL error record directly to stderr."""
    record = logging.LogRecord(component, logging.ERROR, "", 0, message, (), None)
    print(JsonFormatter(context_fn).format(record), file=sys.stderr)


class SafeParser(argparse.ArgumentParser):
    """ArgumentParser that never echoes raw CLI arguments (which may contain secrets) on parse errors."""

    def __init__(
        self,
        *args: Any,
        component: str = "cli",
        context_fn: ContextFn | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._component = component
        self._context_fn = context_fn

    def error(self, message: str) -> NoReturn:
        diagnostic(self._component, "Invalid command arguments; run --help for usage", context_fn=self._context_fn)
        raise SystemExit(2)


class ToolCallLog(Middleware):
    """FastMCP middleware that logs tool name, outcome, and elapsed milliseconds without arguments or bodies."""

    def __init__(self, logger_name: str = "mcp.tools") -> None:
        self._log = logging.getLogger(logger_name)

    async def on_call_tool(self, context: Any, call_next: Any) -> Any:
        tool = getattr(context.message, "name", "?")
        started = time.monotonic()
        try:
            result = await call_next(context)
        except ToolError as exc:
            ms = int((time.monotonic() - started) * 1000)
            if exc.__cause__ is not None:
                self._log.exception("%s crashed after %d ms", tool, ms)
            else:
                self._log.warning("%s error %d ms", tool, ms)
            raise
        except Exception:
            ms = int((time.monotonic() - started) * 1000)
            self._log.exception("%s crashed after %d ms", tool, ms)
            raise
        ms = int((time.monotonic() - started) * 1000)
        failed = bool(getattr(result, "is_error", False))
        self._log.log(logging.WARNING if failed else logging.INFO, "%s %s %d ms", tool, "error" if failed else "ok", ms)
        return result
