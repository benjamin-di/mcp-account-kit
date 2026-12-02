"""Persistent per-account and shared state: UTC daily budgets, pushback pause breaker, and unresolved errors."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .fsio import atomic_write_json, file_key, locked, read_private

log = logging.getLogger(__name__)


def iso(ts: float | None) -> str | None:
    """Format a POSIX timestamp as an ISO-8601 UTC string with second precision."""
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds") if ts else None


class StateStore:
    """Persistent state for daily UTC request budgets, pushback pauses, and unresolved operation errors."""

    def __init__(
        self,
        state_dir: Path,
        *,
        budget: int,
        error_factory: Callable[..., Exception],
        valid_codes: Collection[str],
        service_name: str = "provider",
        clock: Callable[[], float] = time.time,
        name: str = "state.json",
        first_pause: int = 300,
        block_pause: int = 1800,
        pushback_memory: int = 7200,
        pause_code: str = "rate_limited",
        budget_code: str = "budget_exhausted",
    ) -> None:
        self.path = Path(state_dir) / name
        self.budget = budget
        self._error_factory = error_factory
        self._valid_codes = frozenset(valid_codes)
        self._service_name = service_name
        self._clock = clock
        self._first_pause = first_pause
        self._block_pause = block_pause
        self._pushback_memory = pushback_memory
        self._pause_code = pause_code
        self._budget_code = budget_code
        self._lock = threading.RLock()
        self._lock_path = self.path.with_name(f".{name}.lock")
        self._key = file_key(self.path)
        self._data: dict[str, Any] = self._load()

    def _sync(self) -> None:
        key = file_key(self.path)
        if key != self._key:
            self._key, self._data = key, self._load()

    @contextmanager
    def _change(self) -> Iterator[None]:
        with self._lock, locked(self._lock_path):
            self._sync()
            yield
            self._save()

    def _load(self) -> dict[str, Any]:
        try:
            raw = read_private(self.path, 256 * 1024)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict):
                errors = data.get("errors")
                data["errors"] = {
                    op: e
                    for op, e in (errors.items() if isinstance(errors, dict) else ())
                    if isinstance(e, dict)
                    and e.get("code") in self._valid_codes
                    and isinstance(e.get("at"), int | float)
                }
                return data
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning("%s unreadable (%s); starting from defaults", self.path.name, type(exc).__name__)
        return {}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(self.path, self._data)
            self._key = file_key(self.path)
        except OSError as exc:
            log.error("could not persist %s (%s)", self.path.name, type(exc).__name__)

    def _today(self) -> str:
        return datetime.fromtimestamp(self._clock(), UTC).date().isoformat()

    def take(self) -> None:
        """Spend one request from today's UTC budget, or raise the configured budget error."""
        with self._change():
            day = self._data.get("budget")
            if not isinstance(day, dict) or day.get("day") != self._today():
                day = {"day": self._today(), "used": 0}
                self._data["budget"] = day
            if day["used"] >= self.budget:
                raise self._error_factory(self._budget_code, log_detail=f"budget {self.budget} spent")
            day["used"] += 1

    def check_pause(self) -> None:
        """Raise the configured pause error with ``retry_after_seconds`` if a pushback pause is active."""
        with self._lock:
            self._sync()
            paused_until = self._data.get("paused_until") or 0
            now = self._clock()
            if paused_until > now:
                remaining = max(1, int(paused_until - now))
                raise self._error_factory(
                    self._pause_code,
                    log_detail="pause active",
                    retry_after_seconds=remaining,
                )

    def pause(self, reason: str, *, retry_after: int | None = None) -> int:
        """Activate or escalate the pushback pause breaker and return the chosen pause duration in seconds."""
        with self._change():
            now = self._clock()
            repeat = now - (self._data.get("last_pushback_at") or 0) < self._pushback_memory
            seconds = self._block_pause if repeat else self._first_pause
            if retry_after is not None:
                seconds = max(seconds, min(retry_after, self._block_pause))
            self._data.update(paused_until=now + seconds, pause_reason=reason, last_pushback_at=now)
        log.warning("%s pushed back (%s); pausing %d s", self._service_name, reason, seconds)
        return seconds

    def fail(self, op: str, code: str) -> None:
        """Record an unresolved error code for ``op``."""
        with self._change():
            self._data.setdefault("errors", {})[op] = {"code": code, "at": self._clock()}

    def succeed(self, op: str) -> None:
        """Clear any unresolved error for ``op``."""
        with self._lock:
            self._sync()
            if op not in self._data.get("errors", {}):
                return
        with self._change():
            self._data.get("errors", {}).pop(op, None)

    def clear_codes(self, codes: Collection[str]) -> None:
        """Clear all unresolved errors whose code is in ``codes`` (e.g. sign-in errors after a fresh session)."""
        target = frozenset(codes)
        with self._lock:
            self._sync()
            if not any(e["code"] in target for e in self._data.get("errors", {}).values()):
                return
        with self._change():
            errors = self._data.get("errors", {})
            for op in [op for op, e in errors.items() if e["code"] in target]:
                del errors[op]

    def _last_error(self) -> dict[str, Any] | None:
        errors = self._data.get("errors", {})
        if not errors:
            return None
        op, e = max(errors.items(), key=lambda item: item[1]["at"])
        return {"code": e["code"], "at": iso(e["at"]), "tool": op}

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of budget usage, active pause, and latest unresolved error."""
        with self._lock:
            self._sync()
            day = self._data.get("budget") or {}
            paused = self._data.get("paused_until") or 0
            return {
                "budget": {
                    "limit": self.budget,
                    "used": day.get("used", 0) if day.get("day") == self._today() else 0,
                    "resets": "00:00 UTC",
                },
                "paused_until": iso(paused) if paused > self._clock() else None,
                "last_error": self._last_error(),
            }

    def now(self) -> float:
        """Return the current clock timestamp."""
        return self._clock()
