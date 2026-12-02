"""Per-person session storage with AES-256-GCM sealing and strict domain-allowlist cookie validation.

When ``session_key`` is configured, sessions are encrypted at rest with AES-256-GCM using
``f"{aad_prefix}:{person_id}"`` as associated authenticated data (AAD), preventing cross-person file swaps.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fsio import atomic_write_bytes, atomic_write_json, file_key, locked, read_private

MAX_SESSION_BYTES = 512 * 1024
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


class SessionError(Exception):
    """Saved session is unreadable, invalid, or tampered."""


@dataclass(frozen=True)
class SessionData:
    generation: int
    user_agent: str
    cookies: list[dict[str, Any]]
    saved_at: float
    account_hint: str | None = None
    provider_user_id: str | None = None
    session_id: str = ""


def validate_cookies(cookies: Any, *, allowed_domains: tuple[str, ...]) -> list[dict[str, Any]]:
    """Accept only well-formed cookies whose domain matches ``allowed_domains`` (exact or subdomain)."""
    if not isinstance(cookies, list):
        raise SessionError("cookies must be a list")
    normalized_domains = tuple(d.strip().lower().lstrip(".") for d in allowed_domains if d.strip().lstrip("."))
    if not normalized_domains:
        raise ValueError("allowed_domains must contain at least one domain")
    out: list[dict[str, Any]] = []
    for raw in cookies:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        value = str(raw.get("value") or "")
        domain = str(raw.get("domain") or "").strip().lower()
        if not name or not domain:
            continue
        bare = domain.lstrip(".")
        if not any(bare == allowed or bare.endswith(f".{allowed}") for allowed in normalized_domains):
            continue
        expires = raw.get("expires")
        valid_expires = (
            int(expires) if isinstance(expires, int | float) and not isinstance(expires, bool) and expires > 0 else None
        )
        out.append(
            {
                "name": name,
                "value": value,
                "domain": domain,
                "path": str(raw.get("path") or "/"),
                "secure": bool(raw.get("secure", True)),
                "expires": valid_expires,
            }
        )
    return out


class LocalSession:
    """Thread-safe, cross-process-locked per-person cookie session store with optional AES-256-GCM sealing."""

    def __init__(
        self,
        path: Path,
        *,
        seal_magic: bytes,
        aad_prefix: str,
        allowed_domains: tuple[str, ...],
        person_id: str = "default",
        session_key: bytes | None = None,
        is_disconnected: Callable[[], bool] | None = None,
        max_bytes: int = MAX_SESSION_BYTES,
    ) -> None:
        if not seal_magic:
            raise ValueError("seal_magic must be non-empty bytes")
        if not aad_prefix:
            raise ValueError("aad_prefix must be non-empty")
        if not allowed_domains:
            raise ValueError("allowed_domains must not be empty")
        if session_key is not None and len(session_key) != 32:
            raise ValueError("session_key must be exactly 32 bytes (AES-256)")
        self.path = Path(path)
        self.person_id = person_id
        self._seal_magic = seal_magic
        self._aad_prefix = aad_prefix
        self._allowed_domains = allowed_domains
        self._key = session_key
        self._is_disconnected = is_disconnected
        self._max_bytes = max_bytes
        self._lock = threading.RLock()
        self._lock_path = self.path.with_name(f".{self.path.name}.lock")
        self._file_key: tuple[int, int, int] | None = None
        self._cached: SessionData | None = None

    def _aad(self) -> bytes:
        return f"{self._aad_prefix}:{self.person_id}".encode()

    def _decode(self, raw: bytes) -> dict[str, Any]:
        if self._key is not None:
            magic_len = len(self._seal_magic)
            if not raw.startswith(self._seal_magic) or len(raw) < magic_len + 12 + 16:
                raise SessionError("sealed session has invalid format")
            nonce = raw[magic_len : magic_len + 12]
            ciphertext = raw[magic_len + 12 :]
            try:
                plaintext = AESGCM(self._key).decrypt(nonce, ciphertext, self._aad())
            except Exception as exc:
                raise SessionError("sealed session decryption failed") from exc
            try:
                data = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise SessionError("sealed session payload is not valid JSON") from exc
        else:
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise SessionError("session payload is not valid JSON") from exc
        if not isinstance(data, dict):
            raise SessionError("session payload must be an object")
        return data

    def _encode(self, payload: dict[str, Any]) -> bytes:
        plaintext = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        if self._key is None:
            return plaintext
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, self._aad())
        return self._seal_magic + nonce + ciphertext

    def _read_unfiltered(self) -> SessionData | None:
        fk = file_key(self.path)
        if fk is None:
            self._file_key = None
            self._cached = None
            return None
        if fk == self._file_key and self._cached is not None:
            return self._cached
        try:
            raw = read_private(self.path, self._max_bytes)
        except FileNotFoundError:
            self._file_key = None
            self._cached = None
            return None
        except OSError as exc:
            raise SessionError(f"session unreadable: {type(exc).__name__}") from exc
        if len(raw) > self._max_bytes:
            raise SessionError("session file exceeds maximum size")
        data = self._decode(raw)
        cookies = validate_cookies(data.get("cookies", []), allowed_domains=self._allowed_domains)
        ua = str(data.get("user_agent") or DEFAULT_UA).strip() or DEFAULT_UA
        try:
            gen = int(data.get("generation") or 1)
            saved_at = float(data.get("saved_at") or 0.0)
        except (TypeError, ValueError) as exc:
            raise SessionError("session metadata has invalid numeric fields") from exc
        uid = str(data["provider_user_id"]) if data.get("provider_user_id") else None
        hint = str(data["account_hint"]) if data.get("account_hint") else None
        sid = str(data.get("session_id") or f"legacy:{gen}:{saved_at}")
        self._cached = SessionData(
            generation=gen,
            user_agent=ua,
            cookies=cookies,
            saved_at=saved_at,
            account_hint=hint,
            provider_user_id=uid,
            session_id=sid,
        )
        self._file_key = fk
        return self._cached

    def load(self) -> SessionData | None:
        """Load the current session, or ``None`` if absent or disconnected."""
        with self._lock:
            if self._is_disconnected is not None and self._is_disconnected():
                self._file_key = None
                self._cached = None
                return None
            return self._read_unfiltered()

    def save(
        self,
        *,
        user_agent: str,
        cookies: list[dict[str, Any]],
        provider_user_id: str | None = None,
        account_hint: str | None = None,
    ) -> int:
        """Validate cookies, increment monotonic generation, persist atomically, and return the new generation."""
        valid = validate_cookies(cookies, allowed_domains=self._allowed_domains)
        if not valid:
            raise SessionError("no valid cookies to save")
        with self._lock, locked(self._lock_path):
            existing: SessionData | None = None
            try:
                existing = self._read_unfiltered()
            except SessionError:
                existing = None
            gen = (existing.generation + 1) if existing else 1
            payload: dict[str, Any] = {
                "generation": gen,
                "session_id": uuid.uuid4().hex,
                "user_agent": (user_agent or DEFAULT_UA).strip() or DEFAULT_UA,
                "cookies": valid,
                "saved_at": time.time(),
            }
            if provider_user_id:
                payload["provider_user_id"] = provider_user_id
            if account_hint:
                payload["account_hint"] = account_hint
            if self._key is not None:
                atomic_write_bytes(self.path, self._encode(payload))
            else:
                atomic_write_json(self.path, payload)
            self._file_key = file_key(self.path)
            self._cached = SessionData(
                generation=gen,
                user_agent=payload["user_agent"],
                cookies=valid,
                saved_at=payload["saved_at"],
                account_hint=account_hint,
                provider_user_id=provider_user_id,
                session_id=payload["session_id"],
            )
            return gen

    def clear(self) -> bool:
        """Delete the saved session file and clear in-memory cache; return ``True`` if a file existed."""
        with self._lock, locked(self._lock_path):
            existed = self.path.exists()
            self.path.unlink(missing_ok=True)
            self._file_key = None
            self._cached = None
            return existed

    def cookie_dict(self) -> dict[str, str]:
        """Return unexpired ``{name: value}`` cookies from the current session, or ``{}``."""
        data = self.load()
        if data is None:
            return {}
        now = time.time()
        return {c["name"]: c["value"] for c in data.cookies if c.get("expires") is None or c["expires"] > now}
