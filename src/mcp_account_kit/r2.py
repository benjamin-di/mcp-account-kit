"""Typed R2 prepare->commit guard with locked atomic intent persistence, caps, freeze, and idempotent replay."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from .fsio import atomic_write_bytes, locked, read_private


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

    _MAX_STATE_BYTES = 512 * 1024
    _UNKNOWN_OUTCOME: dict[str, Any] = {"status": "outcome_unknown", "retryable": False}
    _COMPACT_COMMITTED: dict[str, Any] = {"status": "committed", "truncated": True}

    def _today(self) -> str:
        return datetime.fromtimestamp(self._clock(), UTC).date().isoformat()

    @staticmethod
    def _encode(data: dict[str, Any]) -> bytes:
        return (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

    @staticmethod
    def _validate_daily(daily: Any) -> None:
        if not isinstance(daily, dict):
            raise R2Error("state_corrupt", "Persisted R2 daily accounting is invalid.")
        day = daily.get("day")
        if not isinstance(day, str) or len(day) != 10:
            raise R2Error("state_corrupt", "Persisted R2 daily date is missing or invalid.")
        try:
            parsed = date.fromisoformat(day)
        except ValueError as exc:
            raise R2Error("state_corrupt", "Persisted R2 daily date is invalid.") from exc
        if parsed.isoformat() != day:
            raise R2Error("state_corrupt", "Persisted R2 daily date is not canonical YYYY-MM-DD.")
        count = daily.get("count")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise R2Error("state_corrupt", "Persisted R2 daily counter is missing or invalid.")

    def _load(self) -> dict[str, Any]:
        try:
            raw = read_private(self.path, self._MAX_STATE_BYTES)
        except FileNotFoundError:
            return {"tokens": {}, "daily": {"day": self._today(), "count": 0}}
        except OSError as exc:
            raise R2Error("state_corrupt", "Persisted R2 action ledger is unreadable.") from exc
        if len(raw) > self._MAX_STATE_BYTES:
            raise R2Error("state_corrupt", "Persisted R2 action ledger exceeds maximum size.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise R2Error("state_corrupt", "Persisted R2 action ledger is malformed.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("tokens"), dict):
            raise R2Error("state_corrupt", "Persisted R2 action ledger has an invalid schema.")
        self._validate_daily(data.get("daily"))
        return data

    def _worst_case_recovery_size(self, data: dict[str, Any]) -> int:
        """Serialized size if every non-terminal token transitions to ``outcome_unknown``."""
        tokens: dict[str, Any] = {}
        pending_count = 0
        for token_hash, record in data["tokens"].items():
            if isinstance(record, dict) and record.get("status") in ("pending", "submitting"):
                if record.get("status") == "pending":
                    pending_count += 1
                tokens[token_hash] = {
                    **record,
                    "status": "outcome_unknown",
                    "outcome": dict(self._UNKNOWN_OUTCOME),
                }
            else:
                tokens[token_hash] = record
        daily = {
            **data["daily"],
            "count": int(data["daily"]["count"]) + pending_count,
        }
        return len(self._encode({**data, "tokens": tokens, "daily": daily}))

    def _save(self, data: dict[str, Any]) -> None:
        encoded = self._encode(data)
        if len(encoded) > self._MAX_STATE_BYTES:
            raise R2Error("state_corrupt", "Persisted R2 action ledger exceeds maximum size.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(self.path, encoded)

    def _check_policy(self, data: dict[str, Any]) -> None:
        if self.frozen:
            raise R2Error("frozen", "Actions are currently frozen by operator policy.")
        if self.max_daily <= 0:
            raise R2Error("over_cap", "Action is disabled by default (max_daily=0).")
        self._validate_daily(data.get("daily"))
        today = self._today()
        daily = data["daily"]
        if daily["day"] != today:
            daily["day"] = today
            daily["count"] = 0
        if daily["count"] >= self.max_daily:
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
            if self._worst_case_recovery_size(data) > self._MAX_STATE_BYTES:
                raise R2Error("state_corrupt", "Persisted R2 action ledger is full.")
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
                recorded = record.get("outcome")
                if not isinstance(recorded, dict):
                    raise R2Error("state_corrupt", "Persisted R2 action outcome is invalid.")
                return dict(recorded)
            if status == "submitting":
                outcome = dict(self._UNKNOWN_OUTCOME)
                record["status"] = "outcome_unknown"
                record["outcome"] = outcome
                self._save(data)
                raise R2Error("outcome_unknown", "Submission outcome unknown; do not blindly retry.")
            if status != "pending":
                raise R2Error("state_corrupt", "Persisted R2 action record has an invalid status.")

            self._check_policy(data)
            expires_at = record.get("expires_at")
            if (
                isinstance(expires_at, bool)
                or not isinstance(expires_at, (int, float))
                or not math.isfinite(expires_at)
            ):
                raise R2Error("state_corrupt", "Persisted R2 action expiry is invalid.")
            if self._clock() > float(expires_at):
                raise R2Error("token_expired", "confirm_token has expired; run prepare again.")
            preview = record.get("preview")
            if not isinstance(preview, dict):
                raise R2Error("state_corrupt", "Persisted R2 action preview is invalid.")

            # Guarantee recovery room BEFORE persisting intent or performing any provider I/O.
            if self._worst_case_recovery_size(data) > self._MAX_STATE_BYTES:
                raise R2Error("state_corrupt", "Persisted R2 action ledger is full.")

            # Persist intent & reserve cap BEFORE any provider I/O.
            record["status"] = "submitting"
            data["daily"]["count"] = int(data["daily"]["count"]) + 1
            self._save(data)

            try:
                result = submit(copy.deepcopy(preview))
            except Exception as exc:
                outcome = dict(self._UNKNOWN_OUTCOME)
                record["status"] = "outcome_unknown"
                record["outcome"] = outcome
                self._save(data)
                raise R2Error("outcome_unknown", "Submission outcome unknown; do not blindly retry.") from exc

            committed = (
                {"status": "committed", **copy.deepcopy(result)}
                if isinstance(result, dict)
                else dict(self._COMPACT_COMMITTED)
            )
            record["status"] = "committed"
            record["outcome"] = committed
            if self._worst_case_recovery_size(data) > self._MAX_STATE_BYTES:
                committed = dict(self._COMPACT_COMMITTED)
                record["outcome"] = committed
            self._save(data)
            return dict(committed)
