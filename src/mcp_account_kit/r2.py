"""Typed R2 prepare->commit guard with locked atomic intent persistence, caps, freeze, and idempotent replay."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .fsio import atomic_write_json, locked, read_private


class R2Error(Exception):
    """Classified R2 policy or token failure carrying a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class PreparedAction:
    confirm_token: str
    args_hash: str
    expires_at: float
    preview: dict[str, Any]


def args_digest(args: dict[str, Any]) -> str:
    """Deterministic SHA-256 hex digest binding a confirm_token to exact arguments."""
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class R2ActionGuard:
    """Durable, file-locked prepare->commit guard for irreversible (R2) MCP actions.

    Enforces off-by-default daily caps (``max_daily=0``), immediate ``frozen`` stop,
    random single-use tokens bound to ``(person_id, args_hash)`` with TTL, pre-submit
    intent persistence, and idempotent replay returning the recorded outcome.
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        max_daily: int = 0,
        frozen: bool = False,
        ttl_seconds: int = 600,
        clock: Callable[[], float] = time.time,
        filename: str = "r2_actions.json",
    ) -> None:
        self.path = Path(state_dir) / filename
        self.max_daily = max_daily
        self.frozen = frozen
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._lock_path = self.path.with_name(f".{filename}.lock")

    def _today(self) -> str:
        return datetime.fromtimestamp(self._clock(), UTC).date().isoformat()

    def _load(self) -> dict[str, Any]:
        try:
            raw = read_private(self.path, 512 * 1024)
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict):
                data.setdefault("tokens", {})
                data.setdefault("daily", {})
                return data
        except (FileNotFoundError, OSError, ValueError):
            pass
        return {"tokens": {}, "daily": {}}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.path, data)

    def _check_policy(self, data: dict[str, Any]) -> None:
        if self.frozen:
            raise R2Error("frozen", "Actions are currently frozen by operator policy.")
        if self.max_daily <= 0:
            raise R2Error("over_cap", "Action is disabled by default (max_daily=0).")
        today = self._today()
        daily = data["daily"]
        if daily.get("day") != today:
            daily["day"] = today
            daily["count"] = 0
        if int(daily.get("count", 0)) >= self.max_daily:
            raise R2Error("over_cap", f"Daily cap ({self.max_daily}) reached.")

    def prepare(
        self,
        *,
        person_id: str,
        args: dict[str, Any],
        preview: dict[str, Any],
    ) -> PreparedAction:
        """Mint and persist a single-use confirm_token bound to ``(person_id, args)``."""
        now = self._clock()
        digest = args_digest(args)
        token = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires_at = now + self.ttl_seconds

        with self._lock, locked(self._lock_path):
            data = self._load()
            self._check_policy(data)
            data["tokens"][token_hash] = {
                "person_id": person_id,
                "args_hash": digest,
                "preview": preview,
                "created_at": now,
                "expires_at": expires_at,
                "status": "pending",
                "outcome": None,
            }
            self._save(data)
        return PreparedAction(confirm_token=token, args_hash=digest, expires_at=expires_at, preview=preview)

    def commit(
        self,
        *,
        person_id: str,
        confirm_token: str,
        submit: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        """Validate token, persist intent before I/O, run ``submit`` once (no replay), and persist outcome."""
        if not confirm_token or not confirm_token.strip():
            raise R2Error("invalid_token", "confirm_token is required.")
        token_hash = hashlib.sha256(confirm_token.encode("utf-8")).hexdigest()

        with self._lock, locked(self._lock_path):
            data = self._load()
            record = data["tokens"].get(token_hash)
            if not isinstance(record, dict) or record.get("person_id") != person_id:
                raise R2Error("invalid_token", "Unknown or unauthorized confirm_token.")

            status = record.get("status")
            if status in ("committed", "outcome_unknown"):
                return dict(record["outcome"])

            self._check_policy(data)
            if self._clock() > float(record.get("expires_at", 0)):
                raise R2Error("token_expired", "confirm_token has expired; run prepare again.")

            # Persist intent & reserve cap BEFORE any provider I/O.
            record["status"] = "submitting"
            data["daily"]["count"] = int(data["daily"].get("count", 0)) + 1
            self._save(data)

            try:
                result = submit(dict(record["preview"]))
            except Exception as exc:
                outcome = {"status": "outcome_unknown", "retryable": False}
                record["status"] = "outcome_unknown"
                record["outcome"] = outcome
                self._save(data)
                raise R2Error("outcome_unknown", "Submission outcome unknown; do not blindly retry.") from exc

            committed = {"status": "committed", **result}
            record["status"] = "committed"
            record["outcome"] = committed
            self._save(data)
            return dict(committed)
