"""Single-credential storage (an API token or exported credential file) with optional AES-256-GCM sealing.

``CredentialStore`` keeps one secret per file. With ``key`` configured, the payload is sealed with AES-256-GCM;
the associated authenticated data is ``SEAL_MAGIC`` + NUL + ``aad_prefix``. Callers pass an ``aad_prefix`` that
already names the person (for example ``f"my-mcp:credential:{person_id}"``), so a sealed file copied into another
person's path fails to open. Without ``key`` the file is plaintext JSON; use that only for local
single-user (stdio) setups.

Files are written atomically with mode 0600, symlinks are refused, and files are capped at
``MAX_CREDENTIAL_BYTES``. ``clear()`` on a symlinked path removes the link and never touches its target.
OS failures surface as ``CredentialError`` naming only the exception type.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fsio import _fsync_dir, atomic_write_bytes, locked, read_private

MAX_CREDENTIAL_BYTES = 64 * 1024
SEAL_MAGIC = b"MAKCRED1"
_NONCE = 12
_TAG = 16


def _finite(value: int | float) -> bool:
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


class CredentialError(Exception):
    """Stored credential is unreadable, invalid, tampered, or cannot be written safely."""


@dataclass(frozen=True)
class StoredCredential:
    """A stored secret (never shown in ``repr``), the provider account it belongs to, and when it was saved."""

    secret: str = field(repr=False)
    subject: str
    saved_at: float


class CredentialStore:
    """Thread-safe, cross-process-locked store for one credential with optional AES-256-GCM sealing."""

    def __init__(self, path: Path, *, key: bytes | None, aad_prefix: str) -> None:
        if not aad_prefix:
            raise ValueError("aad_prefix must be non-empty")
        if key is not None and len(key) != 32:
            raise ValueError("key must be exactly 32 bytes (AES-256)")
        self.path = Path(path)
        self._key = key
        self._aad = SEAL_MAGIC + b"\0" + aad_prefix.encode()
        self._lock = threading.RLock()
        self._lock_path = self.path.with_name(f".{self.path.name}.lock")

    def _encode(self, payload: dict[str, Any]) -> bytes:
        plaintext = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        overhead = 0 if self._key is None else len(SEAL_MAGIC) + _NONCE + _TAG
        if len(plaintext) + overhead > MAX_CREDENTIAL_BYTES:
            raise CredentialError("credential exceeds maximum size")
        if self._key is None:
            return plaintext
        nonce = os.urandom(_NONCE)
        return SEAL_MAGIC + nonce + AESGCM(self._key).encrypt(nonce, plaintext, self._aad)

    def _decode(self, raw: bytes) -> dict[str, Any]:
        if self._key is not None:
            if not raw.startswith(SEAL_MAGIC) or len(raw) < len(SEAL_MAGIC) + _NONCE + _TAG:
                raise CredentialError("sealed credential has invalid format")
            nonce = raw[len(SEAL_MAGIC) : len(SEAL_MAGIC) + _NONCE]
            try:
                raw = AESGCM(self._key).decrypt(nonce, raw[len(SEAL_MAGIC) + _NONCE :], self._aad)
            except Exception as exc:
                raise CredentialError("sealed credential decryption failed") from exc
        elif raw.startswith(SEAL_MAGIC):
            raise CredentialError("credential is sealed but no key is configured")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CredentialError("credential payload is not valid JSON") from exc
        if not isinstance(data, dict):
            raise CredentialError("credential payload must be an object")
        return data

    def load(self) -> StoredCredential | None:
        """Return the stored credential, ``None`` if absent; raise ``CredentialError`` if unreadable or tampered."""
        with self._lock:
            try:
                raw = read_private(self.path, MAX_CREDENTIAL_BYTES)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise CredentialError(f"credential unreadable: {type(exc).__name__}") from exc
            if len(raw) > MAX_CREDENTIAL_BYTES:
                raise CredentialError("credential file exceeds maximum size")
            data = self._decode(raw)
            secret = data.get("secret")
            subject = data.get("subject")
            saved_at = data.get("saved_at")
            if (
                not isinstance(secret, str)
                or not secret
                or not isinstance(subject, str)
                or not isinstance(saved_at, int | float)
                or isinstance(saved_at, bool)
                or not _finite(saved_at)
            ):
                raise CredentialError("credential payload has invalid fields")
            return StoredCredential(secret=secret, subject=subject, saved_at=float(saved_at))

    def save(self, secret: str, *, subject: str) -> None:
        """Persist ``secret`` for provider account ``subject`` atomically (0600), replacing any previous one."""
        if not isinstance(secret, str) or not secret:
            raise CredentialError("credential must be a non-empty string")
        encoded = self._encode({"secret": secret, "subject": str(subject), "saved_at": time.time()})
        try:
            with self._lock, locked(self._lock_path):
                if self.path.is_symlink():
                    raise CredentialError("credential path is a symlink")
                atomic_write_bytes(self.path, encoded)
        except OSError as exc:
            raise CredentialError(f"credential not saved: {type(exc).__name__}") from None

    def clear(self) -> bool:
        """Delete the stored credential; return ``True`` if a file existed. Safe to repeat.

        A symlink at ``path`` is removed itself; its target is left untouched.
        """
        try:
            with self._lock, locked(self._lock_path):
                existed = self.path.is_symlink() or self.path.exists()
                self.path.unlink(missing_ok=True)
                if existed:
                    _fsync_dir(self.path.parent)
                return existed
        except OSError as exc:
            raise CredentialError(f"credential not cleared: {type(exc).__name__}") from None
