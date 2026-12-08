from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from mcp_account_kit.credentials import MAX_CREDENTIAL_BYTES, CredentialError, CredentialStore, StoredCredential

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
