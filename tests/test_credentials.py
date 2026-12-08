from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from mcp_account_kit.credentials import (
    MAX_CREDENTIAL_BYTES,
    SEAL_MAGIC,
    CredentialError,
    CredentialStore,
    StoredCredential,
)

KEY = b"k" * 32
SECRET = "synthetic-credential-0123456789"


def _store(path: Path, *, person: str = "person-a", key: bytes | None = KEY) -> CredentialStore:
    return CredentialStore(path, key=key, aad_prefix=f"example-mcp:credential:{person}")


def test_sealed_round_trip_never_writes_plaintext(tmp_path: Path) -> None:
    path = tmp_path / "people" / "person-a" / "credential.bin"
    store = _store(path)
    assert store.load() is None

    store.save(SECRET, subject="account-1")
    raw = path.read_bytes()
    assert SECRET.encode() not in raw
    assert b"account-1" not in raw

    loaded = store.load()
    assert isinstance(loaded, StoredCredential)
    assert loaded.secret == SECRET
    assert loaded.subject == "account-1"
    assert loaded.saved_at > 0
    assert SECRET not in repr(loaded)

    # A fresh instance (another process) reads the same sealed file.
    assert _store(path).load() == loaded


def test_file_is_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    _store(path).save(SECRET, subject="account-1")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_tamper_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    store = _store(path)
    store.save(SECRET, subject="account-1")
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0x01
    path.write_bytes(bytes(raw))
    with pytest.raises(CredentialError):
        store.load()

    path.write_bytes(b"garbage")
    with pytest.raises(CredentialError):
        store.load()


def test_cross_person_swap_is_rejected(tmp_path: Path) -> None:
    a_path = tmp_path / "a.bin"
    b_path = tmp_path / "b.bin"
    _store(a_path, person="person-a").save(SECRET, subject="account-a")
    # Person B's file replaced with person A's sealed bytes (same key).
    b_path.write_bytes(a_path.read_bytes())
    with pytest.raises(CredentialError):
        _store(b_path, person="person-b").load()


def test_wrong_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    _store(path, key=b"1" * 32).save(SECRET, subject="account-1")
    with pytest.raises(CredentialError):
        _store(path, key=b"2" * 32).load()
    # A plaintext reader must not accept a sealed file either.
    with pytest.raises(CredentialError):
        _store(path, key=None).load()


def test_plaintext_mode_without_key(tmp_path: Path) -> None:
    path = tmp_path / "credential.json"
    store = _store(path, key=None)
    store.save(SECRET, subject="account-1")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = store.load()
    assert loaded is not None and loaded.secret == SECRET
    # A sealing reader refuses a plaintext file.
    with pytest.raises(CredentialError):
        _store(path).load()


def test_symlink_is_refused_for_read_and_write(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.bin"
    _store(target).save(SECRET, subject="account-1")
    link = tmp_path / "credential.bin"
    os.symlink(target, link)
    store = _store(link)
    with pytest.raises(CredentialError):
        store.load()
    before = target.read_bytes()
    with pytest.raises(CredentialError):
        store.save("other", subject="account-2")
    assert target.read_bytes() == before
    assert link.is_symlink()


def test_oversize_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    store = _store(path)
    with pytest.raises(CredentialError):
        store.save("x" * (MAX_CREDENTIAL_BYTES + 1), subject="account-1")
    assert not path.exists()

    path.write_bytes(b"\0" * (MAX_CREDENTIAL_BYTES + 1))
    with pytest.raises(CredentialError):
        store.load()


def test_clear_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    store = _store(path)
    assert store.clear() is False
    store.save(SECRET, subject="account-1")
    assert store.clear() is True
    assert store.clear() is False
    assert store.load() is None
    assert not path.exists()


def test_invalid_construction_and_input(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        CredentialStore(tmp_path / "c.bin", key=b"short", aad_prefix="x")
    with pytest.raises(ValueError):
        CredentialStore(tmp_path / "c.bin", key=KEY, aad_prefix="")
    store = _store(tmp_path / "c.bin")
    with pytest.raises(CredentialError):
        store.save("", subject="account-1")
    assert store.load() is None


def test_nonce_is_fresh_on_every_save(tmp_path: Path) -> None:
    path = tmp_path / "credential.bin"
    store = _store(path)
    seen: set[bytes] = set()
    blobs: set[bytes] = set()
    for _ in range(16):
        store.save(SECRET, subject="account-1")
        raw = path.read_bytes()
        seen.add(raw[len(SEAL_MAGIC) : len(SEAL_MAGIC) + 12])
        blobs.add(raw)
    assert len(seen) == 16 and len(blobs) == 16


def test_seal_magic_is_bound_into_aad(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    path = tmp_path / "credential.bin"
    aad_prefix = "example-mcp:credential:person-a"
    nonce = b"n" * 12
    payload = b'{"saved_at": 1.0, "secret": "s", "subject": "a"}'
    # Same key and AAD prefix but sealed without the format magic in the AAD: must not open.
    path.write_bytes(SEAL_MAGIC + nonce + AESGCM(KEY).encrypt(nonce, payload, aad_prefix.encode()))
    with pytest.raises(CredentialError):
        CredentialStore(path, key=KEY, aad_prefix=aad_prefix).load()


@pytest.mark.parametrize("saved_at", ["NaN", "Infinity", "-Infinity", "9" * 400])
def test_non_finite_saved_at_rejected(tmp_path: Path, saved_at: str) -> None:
    path = tmp_path / "credential.json"
    path.write_text(f'{{"secret": "s", "subject": "a", "saved_at": {saved_at}}}')
    with pytest.raises(CredentialError):
        _store(path, key=None).load()


def test_oversize_checked_before_encrypting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import mcp_account_kit.credentials as credentials

    def _no_encrypt(*_a: object, **_k: object) -> bytes:
        raise AssertionError("encrypted an oversize credential")

    monkeypatch.setattr(credentials.AESGCM, "encrypt", _no_encrypt)
    with pytest.raises(CredentialError):
        _store(tmp_path / "credential.bin").save("x" * MAX_CREDENTIAL_BYTES, subject="account-1")


def test_write_and_clear_os_errors_become_credential_errors(tmp_path: Path) -> None:
    # The credential path is a directory: writing and deleting both fail at the OS level.
    path = tmp_path / "credential.bin"
    path.mkdir()
    (path / "keep").write_text("x")
    store = _store(path)
    with pytest.raises(CredentialError) as saved:
        store.save(SECRET, subject="account-1")
    assert SECRET not in str(saved.value)
    with pytest.raises(CredentialError):
        store.clear()
    assert (path / "keep").exists()


def test_clear_on_symlink_removes_link_and_keeps_target(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.bin"
    _store(target).save(SECRET, subject="account-1")
    before = target.read_bytes()
    link = tmp_path / "credential.bin"
    os.symlink(target, link)
    assert _store(link).clear() is True
    assert not link.exists() and not link.is_symlink()
    assert target.read_bytes() == before
