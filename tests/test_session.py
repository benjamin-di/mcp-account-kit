from __future__ import annotations

import time
from pathlib import Path

import pytest

from mcp_account_kit.session import LocalSession, SessionError, validate_cookies


def _good_cookies() -> list[dict[str, object]]:
    future = int(time.time()) + 3600
    return [
        {"name": "sid", "value": "abc", "domain": ".example.com", "path": "/", "secure": True, "expires": future},
        {"name": "sub", "value": "def", "domain": "app.example.com", "path": "/", "secure": True},
        {"name": "evil", "value": "zzz", "domain": "notexample.com", "path": "/", "secure": True},
        {"name": "expired", "value": "old", "domain": "example.com", "path": "/", "expires": 100},
    ]


def test_validate_cookies_domain_filtering() -> None:
    cleaned = validate_cookies(_good_cookies(), allowed_domains=("example.com",))
    names = [c["name"] for c in cleaned]
    assert names == ["sid", "sub", "expired"]

    with pytest.raises(SessionError, match="must be a list"):
        validate_cookies("not-a-list", allowed_domains=("example.com",))


def test_sealed_round_trip_monotonic_generation_and_clear(tmp_path: Path) -> None:
    key = b"k" * 32
    path = tmp_path / "session.bin"
    store = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        person_id="person-a",
        session_key=key,
    )
    assert store.load() is None

    gen1 = store.save(
        user_agent="TestUA/1.0",
        cookies=_good_cookies(),
        provider_user_id="uid-1",
        account_hint="a@example.com",
    )
    assert gen1 == 1
    raw = path.read_bytes()
    assert raw.startswith(b"EXMP1")
    assert b"abc" not in raw

    loaded = store.load()
    assert loaded is not None
    assert loaded.generation == 1
    assert loaded.user_agent == "TestUA/1.0"
    assert loaded.provider_user_id == "uid-1"
    assert loaded.account_hint == "a@example.com"
    assert store.cookie_dict() == {"sid": "abc", "sub": "def"}

    gen2 = store.save(user_agent="TestUA/2.0", cookies=_good_cookies())
    assert gen2 == 2
    assert store.clear() is True
    assert store.clear() is False
    assert store.load() is None


def test_wrong_person_aad_and_wrong_key_refused(tmp_path: Path) -> None:
    key1 = b"1" * 32
    key2 = b"2" * 32
    path = tmp_path / "session.bin"

    person_a = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        person_id="person-a",
        session_key=key1,
    )
    person_a.save(user_agent="UA", cookies=_good_cookies())

    person_b = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        person_id="person-b",
        session_key=key1,
    )
    with pytest.raises(SessionError, match="decryption failed"):
        person_b.load()

    wrong_key = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        person_id="person-a",
        session_key=key2,
    )
    with pytest.raises(SessionError, match="decryption failed"):
        wrong_key.load()


def test_disconnect_barrier_hides_session(tmp_path: Path) -> None:
    disconnected = [False]
    path = tmp_path / "session.json"
    store = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        is_disconnected=lambda: disconnected[0],
    )
    store.save(user_agent="UA", cookies=_good_cookies())
    assert store.load() is not None

    disconnected[0] = True
    assert store.load() is None
    assert store.cookie_dict() == {}
    # Re-saving while disconnected still preserves monotonic generation (> 1)
    assert store.save(user_agent="UA2", cookies=_good_cookies()) == 2


def test_session_key_length_tamper_and_symlink_guards(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        LocalSession(
            tmp_path / "bad.bin",
            seal_magic=b"EXMP1",
            aad_prefix="example-mcp:session",
            allowed_domains=("example.com",),
            session_key=b"short-16-byte-ky",
        )

    key = b"k" * 32
    path = tmp_path / "tamper.bin"
    store = LocalSession(
        path,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
        person_id="person-a",
        session_key=key,
    )
    store.save(user_agent="UA", cookies=_good_cookies())
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0xFF
    path.write_bytes(bytes(raw))
    store._file_key = None
    with pytest.raises(SessionError, match="decryption failed"):
        store.load()

    # Symlink refusal
    target = tmp_path / "real.json"
    target.write_text('{"cookies": []}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    sym_store = LocalSession(
        link,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
    )
    with pytest.raises(SessionError, match="unreadable"):
        sym_store.load()

    # Corrupt numeric metadata raises SessionError, not ValueError
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text('{"cookies": [], "generation": "nan"}', encoding="utf-8")
    corrupt_store = LocalSession(
        corrupt,
        seal_magic=b"EXMP1",
        aad_prefix="example-mcp:session",
        allowed_domains=("example.com",),
    )
    with pytest.raises(SessionError, match="invalid numeric fields"):
        corrupt_store.load()
