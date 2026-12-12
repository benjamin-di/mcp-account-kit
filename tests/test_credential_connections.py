"""Boundary tests for ``CredentialConnections`` with a real ``BrowserAuth`` session store and a real backend.

The backend stores credentials in a real ``CredentialStore``; ``BrowserAuth`` reads seeded browser session rows,
so identity, ``Origin`` and freshness checks run through the production ``signin-window`` code paths.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from signin_window.oidc import BrowserAuth, OIDCConfig
from starlette.testclient import TestClient

from mcp_account_kit.connections import (
    CredentialConnections,
    CredentialFileError,
    CredentialForm,
    CredentialResult,
    PersonalConnectionsConfig,
    subject_person_id,
)
from mcp_account_kit.credentials import CredentialStore

ISSUER = "https://id.example.test"
PUBLIC = "https://example.test"
ORIGIN = {"Origin": PUBLIC}
MATERIAL = "synthetic-token-7f3a9c\nline-two"
KEY = b"s" * 32


@dataclass
class _StoreBackend:
    """Provider-like backend persisting validated material in per-person ``CredentialStore`` files."""

    root: Path
    attempts: dict[str, str] = field(default_factory=dict)
    calls: list[tuple[str, str, str]] = field(default_factory=list)
    disconnected: set[str] = field(default_factory=set)
    reject_with: str | None = None
    raise_with: Exception | None = None

    def store(self, person_id: str) -> CredentialStore:
        return CredentialStore(
            self.root / person_id / "credential.bin", key=KEY, aad_prefix=f"example:credential:{person_id}"
        )

    def ensure_person(self, person_id: str, *, identity: Any, label: str | None = None, explicit: bool = False) -> None:
        return None

    def is_disconnected(self, person_id: str) -> bool:
        return person_id in self.disconnected

    def is_signed_in(self, person_id: str) -> bool:
        return self.store(person_id).load() is not None

    def begin_connect(self, person_id: str) -> str:
        attempt = secrets.token_hex(8)
        self.attempts[person_id] = attempt
        return attempt

    def publish_credential(self, person_id: str, *, material: str, expected_attempt: str) -> CredentialResult:
        self.calls.append((person_id, material, expected_attempt))
        if self.raise_with is not None:
            raise self.raise_with
        if expected_attempt != self.attempts.get(person_id):
            return CredentialResult(False, "This attempt expired; try again.")
        if self.reject_with is not None:
            return CredentialResult(False, self.reject_with)
        self.store(person_id).save(material, subject="account-1")
        self.disconnected.discard(person_id)
        return CredentialResult(True, "Connected as account-1.")

    def disconnect(self, person_id: str) -> None:
        self.store(person_id).clear()
        self.disconnected.add(person_id)


def _config(
    tmp_path: Path, *, display: str = "Example", public_url: str = PUBLIC, subject_mode: bool = True
) -> PersonalConnectionsConfig:
    return PersonalConnectionsConfig(
        service_name="example",
        display_name=display,
        intro_text="Upload your <credential> file.",
        env_prefix="EXAMPLE",
        public_url=public_url,
        login_url="",
        login_token="",
        state_dir=tmp_path / "state",
        subject_mode=subject_mode,
    )


def _auth(
    tmp_path: Path, public_url: str = PUBLIC, *, required_group: str = "", claim_names: tuple[str, ...] = ()
) -> BrowserAuth:
    return BrowserAuth(
        OIDCConfig(
            ISSUER,
            "example-connections",
            public_url,
            tmp_path / "browser",
            cookie_name="__Host-example-connections",
            required_group=required_group,
            claim_names=claim_names,
        )
    )


FORM = CredentialForm(
    title="Upload <your> credential",
    instructions=("Export it from the app & paste it here.", "Step <two>."),
    accept=".txt",
    max_bytes=4096,
)


@dataclass
class _Harness:
    client: TestClient
    backend: _StoreBackend
    auth: BrowserAuth
    person: str

    def sign_in(
        self,
        *,
        fresh: bool = True,
        sub: str = "user-1",
        groups: tuple[str, ...] = (),
        claims: dict[str, Any] | None = None,
        client: TestClient | None = None,
    ) -> str:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        self.auth.store.save(
            sid,
            {
                "issuer": ISSUER,
                "sub": sub,
                "name": "User One",
                "groups": list(groups),
                "claims": dict(claims or {}),
                "expires": now + 3600,
                "reauthenticated_at": now if fresh else now - 3600,
            },
        )
        (client or self.client).cookies.set(self.auth.cookie, sid)
        return sid


def _harness(tmp_path: Path, *, form: CredentialForm = FORM, display: str = "Example") -> _Harness:
    backend = _StoreBackend(tmp_path / "people")
    auth = _auth(tmp_path)
    conns = CredentialConnections(backend, _config(tmp_path, display=display), form, auth=auth)
    client = TestClient(conns.build_app(), base_url=PUBLIC)
    return _Harness(client, backend, auth, subject_person_id(ISSUER, "user-1"))


def _paste(h: _Harness, text: str, **kw: Any) -> Any:
    return h.client.post(
        "/connections/submit",
        data={"credential_text": text},
        files={"credential_file": ("", b"", "application/octet-stream")},
        headers=kw.pop("headers", ORIGIN),
        follow_redirects=False,
    )


def _upload(h: _Harness, content: bytes, **kw: Any) -> Any:
    return h.client.post(
        "/connections/submit",
        data={"credential_text": ""},
        files={"credential_file": ("credential.txt", content, "text/plain")},
        headers=kw.pop("headers", ORIGIN),
        follow_redirects=False,
    )


def _assert_nothing_stored(h: _Harness) -> None:
    assert h.backend.store(h.person).load() is None


def test_constructor_does_not_require_login_relay(tmp_path: Path) -> None:
    h = _harness(tmp_path)  # empty login_url/login_token are accepted
    assert h.client.get("/connections/", follow_redirects=False).status_code == 303
    from mcp_account_kit import connections

    source = Path(connections.__file__).read_text(encoding="utf-8")
    cred_src = source[source.index("class CredentialConnections") :]
    assert "signin_window.relay" not in cred_src
    assert "signin_window.client" not in cred_src


def test_root_and_anonymous_index_redirect(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    root = h.client.get("/", follow_redirects=False)
    assert root.status_code == 303 and root.headers["location"] == "/connections/"
    bare = h.client.get("/connections", follow_redirects=False)
    assert bare.status_code == 303 and bare.headers["location"] == "/connections/"
    idx = h.client.get("/connections/", follow_redirects=False)
    assert idx.status_code == 303 and idx.headers["location"] == "/connections/login?automatic=1"


def test_anonymous_submit_refused(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    resp = _paste(h, MATERIAL)
    assert resp.status_code == 401
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)
    assert MATERIAL not in resp.text


def test_wrong_origin_refused(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    for headers in ({"Origin": "https://evil.example.test"}, {}):
        resp = _paste(h, MATERIAL, headers=headers)
        assert resp.status_code == 403
        assert MATERIAL not in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_stale_sign_in_requires_reauth_and_backend_not_called(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in(fresh=False)
    resp = _paste(h, MATERIAL)
    assert resp.status_code == 403
    assert "/connections/login?reauth=1" in resp.text
    assert MATERIAL not in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


@pytest.mark.parametrize("which", ["both", "neither", "whitespace"])
def test_exactly_one_field_required(tmp_path: Path, which: str) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    if which == "both":
        resp = h.client.post(
            "/connections/submit",
            data={"credential_text": MATERIAL},
            files={"credential_file": ("c.txt", MATERIAL.encode(), "text/plain")},
            headers=ORIGIN,
        )
    elif which == "neither":
        resp = _paste(h, "")
    else:
        resp = _paste(h, "  \n\t ")
    assert resp.status_code == 400
    assert resp.headers["cache-control"] == "no-store"
    assert MATERIAL not in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_oversize_upload_413_and_backend_not_called(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    big = b"A" * (FORM.max_bytes + 1)
    resp = _upload(h, big)
    assert resp.status_code == 413
    resp = _paste(h, "B" * (FORM.max_bytes + 1))
    assert resp.status_code == 413
    # Far beyond the cap: rejected while streaming, before the multipart body is fully parsed.
    resp = _upload(h, b"C" * (FORM.max_bytes * 64))
    assert resp.status_code == 413
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_oversize_chunked_body_without_length_413(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()

    def body() -> Any:
        yield b'--b\r\nContent-Disposition: form-data; name="credential_file"; filename="c.txt"\r\n\r\n'
        for _ in range(64):
            yield b"E" * FORM.max_bytes
        yield b"\r\n--b--\r\n"

    resp = h.client.post(
        "/connections/submit",
        content=body(),
        headers={**ORIGIN, "Content-Type": "multipart/form-data; boundary=b"},
    )
    assert resp.status_code == 413
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_exact_cap_is_accepted(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    material = "D" * FORM.max_bytes
    resp = _upload(h, material.encode())
    assert resp.status_code == 200
    assert h.backend.calls[0][1] == material


def test_invalid_utf8_400(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    resp = _upload(h, b"token-\xff\xfe-bytes")
    assert resp.status_code == 400
    assert "UTF-8" in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_backend_rejection_message_shown_escaped_nothing_stored(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    h.backend.reject_with = "<script>alert(1)</script> was not accepted"
    resp = _paste(h, MATERIAL)
    assert resp.status_code == 422
    assert resp.headers["cache-control"] == "no-store"
    assert "<script>alert(1)</script>" not in resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt; was not accepted" in resp.text
    assert MATERIAL not in resp.text
    assert len(h.backend.calls) == 1
    _assert_nothing_stored(h)


def test_backend_exception_502_without_material(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    h = _harness(tmp_path)
    h.sign_in()
    h.backend.raise_with = RuntimeError(f"provider echoed {MATERIAL}")
    resp = _paste(h, MATERIAL)
    assert resp.status_code == 502
    assert resp.headers["cache-control"] == "no-store"
    assert MATERIAL not in resp.text
    assert "provider echoed" not in resp.text
    assert len(h.backend.calls) == 1
    _assert_nothing_stored(h)
    for record in caplog.records:
        trace = logging.Formatter().formatException(record.exc_info) if record.exc_info else ""
        rendered = record.getMessage() + trace
        assert "synthetic-token" not in rendered


def test_success_passes_exact_material_and_attempt(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    h = _harness(tmp_path)
    h.sign_in()
    resp = _upload(h, b"\xef\xbb\xbf" + MATERIAL.encode())
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    assert "Connected as account-1." in resp.text
    assert "synthetic-token" not in resp.text
    assert h.backend.calls == [(h.person, MATERIAL, h.backend.attempts[h.person])]
    stored = h.backend.store(h.person).load()
    assert stored is not None and stored.secret == MATERIAL

    # Pasted text works the same way and gets a new attempt.
    first_attempt = h.backend.attempts[h.person]
    resp = _paste(h, MATERIAL)
    assert resp.status_code == 200
    assert h.backend.calls[-1] == (h.person, MATERIAL, h.backend.attempts[h.person])
    assert h.backend.attempts[h.person] != first_attempt

    page = h.client.get("/connections/")
    assert "Connected" in page.text and "Disconnect" in page.text
    assert "synthetic-token" not in page.text
    for record in caplog.records:
        assert "synthetic-token" not in record.getMessage()


def test_disconnect_requires_identity_and_origin(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    assert _paste(h, MATERIAL).status_code == 200
    assert h.backend.store(h.person).load() is not None

    bad = h.client.post("/connections/disconnect", headers={"Origin": "https://evil.example.test"})
    assert bad.status_code == 403
    assert h.backend.store(h.person).load() is not None

    h.client.cookies.clear()
    anon = h.client.post("/connections/disconnect", headers=ORIGIN)
    assert anon.status_code == 401
    assert h.backend.store(h.person).load() is not None

    h.sign_in()
    ok = h.client.post("/connections/disconnect", headers=ORIGIN, follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/connections/"
    assert ok.headers["cache-control"] == "no-store"
    _assert_nothing_stored(h)
    assert h.person in h.backend.disconnected


def test_page_escapes_display_strings_and_renders_form(tmp_path: Path) -> None:
    form = CredentialForm(
        title="Upload <b>credential</b>",
        instructions=("Open <app> & export",),
        file_label="File <x>",
        paste_label="Paste <y>",
        accept='.txt" onclick="x',
        max_bytes=2048,
    )
    h = _harness(tmp_path, form=form, display="Ex<ample>")
    h.sign_in()
    page = h.client.get("/connections/")
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    text = page.text
    for raw in ("<b>credential</b>", "<app>", "File <x>", "Paste <y>", "Ex<ample>", '" onclick="x'):
        assert raw not in text
    assert "Upload &lt;b&gt;credential&lt;/b&gt;" in text
    assert "Open &lt;app&gt; &amp; export" in text
    assert 'enctype="multipart/form-data"' in text
    assert 'name="credential_file"' in text and 'name="credential_text"' in text
    assert 'action="/connections/submit"' in text
    assert 'action="/connections/logout"' in text
    assert "Disconnect" not in text  # not connected yet


def test_subpath_prefix_routes(tmp_path: Path) -> None:
    backend = _StoreBackend(tmp_path / "people")
    public = PUBLIC + "/sub"
    auth = _auth(tmp_path, public)
    conns = CredentialConnections(backend, _config(tmp_path, public_url=public), FORM, auth=auth)
    client = TestClient(conns.build_app(), base_url=PUBLIC)
    h = _Harness(client, backend, auth, subject_person_id(ISSUER, "user-1"))
    h.sign_in()
    assert client.get("/sub/", follow_redirects=False).headers["location"] == "/sub/connections/"
    page = client.get("/sub/connections/")
    assert 'action="/sub/connections/submit"' in page.text
    body, headers = _multipart([("credential_text", MATERIAL.encode(), None)])
    resp = client.post("/sub/connections/submit", content=body, headers=headers)
    assert resp.status_code == 200
    assert backend.calls == [(h.person, MATERIAL, backend.attempts[h.person])]


# --- Review follow-ups -------------------------------------------------------------------------------------------

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | getattr(os, "O_TMPFILE", 0)
_file_writes: list[str] | None = None


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if _file_writes is None or event != "open":
        return
    path, mode, flags = args
    if (isinstance(mode, str) and any(c in mode for c in "wax+")) or (isinstance(flags, int) and flags & _WRITE_FLAGS):
        _file_writes.append(str(path))


sys.addaudithook(_audit)


def _writes_during(call: Any) -> tuple[Any, list[str]]:
    global _file_writes
    _file_writes = []
    try:
        result = call()
        return result, list(_file_writes)
    finally:
        _file_writes = None


def _multipart(parts: list[tuple[str, bytes, str | None]], boundary: str = "xb") -> tuple[bytes, dict[str, str]]:
    body = b""
    for name, data, filename in parts:
        disposition = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename is not None else "")
        body += f"--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n".encode() + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return body, {**ORIGIN, "Content-Type": f"multipart/form-data; boundary={boundary}"}


def _post_raw(h: _Harness, parts: list[tuple[str, bytes, str | None]]) -> Any:
    body, headers = _multipart(parts)
    return h.client.post("/connections/submit", content=body, headers=headers, follow_redirects=False)


@pytest.mark.parametrize("extra", [1, 4096, 16 * 1024 - 512])
def test_default_cap_upload_never_touches_disk(tmp_path: Path, extra: int) -> None:
    h = _harness(tmp_path, form=CredentialForm(title="Upload", instructions=()))
    h.sign_in()
    h.backend.reject_with = "Not accepted."
    cap = CredentialForm(title="", instructions=()).max_bytes
    over, writes = _writes_during(lambda: _upload(h, b"F" * (cap + extra)))
    assert over.status_code == 413
    assert writes == []
    at_cap, writes = _writes_during(lambda: _upload(h, b"G" * cap))
    assert at_cap.status_code == 422
    assert writes == []
    assert len(h.backend.calls) == 1 and len(h.backend.calls[0][1]) == cap
    _assert_nothing_stored(h)


def test_urlencoded_submit_rejected(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    resp = h.client.post("/connections/submit", data={"credential_text": MATERIAL}, headers=ORIGIN)
    assert resp.status_code == 400
    assert MATERIAL not in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_pasted_text_requires_strict_utf8(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    resp = _post_raw(h, [("credential_text", b"token-\xff\xfe-latin", None)])
    assert resp.status_code == 400
    assert "UTF-8" in resp.text
    assert h.backend.calls == [] and h.backend.attempts == {}
    # A BOM is stripped and valid UTF-8 passes through exactly.
    resp = _post_raw(h, [("credential_text", b"\xef\xbb\xbf" + "töken".encode(), None)])
    assert resp.status_code == 200
    assert h.backend.calls[-1][1] == "töken"


@pytest.mark.parametrize(
    "parts",
    [
        [("credential_text", b"one", None), ("credential_text", b"two", None)],
        [("credential_file", b"one", "a.txt"), ("credential_file", b"two", "b.txt")],
        [("credential_file", b"not-a-file", None)],
        [("credential_text", b"a-file", "c.txt")],
        [("other", b"x", "x.txt"), ("credential_file", b"token", "c.txt")],
        [(f"f{i}", b"x", None) for i in range(8)] + [("credential_text", b"token", None)],
        [("credential_text", b"token", None), ("", b"x", None)],
    ],
    ids=["dup-text", "dup-file", "string-in-file", "file-in-text", "two-files", "too-many-fields", "no-name"],
)
def test_multipart_edge_cases_rejected(tmp_path: Path, parts: list[tuple[str, bytes, str | None]]) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    resp = _post_raw(h, parts)
    assert resp.status_code == 400
    assert resp.headers["cache-control"] == "no-store"
    assert h.backend.calls == [] and h.backend.attempts == {}
    _assert_nothing_stored(h)


def test_malformed_multipart_and_missing_boundary_rejected(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    garbage = h.client.post(
        "/connections/submit",
        content=b"--xb\r\nnot a header\r\n\r\nzz",
        headers={**ORIGIN, "Content-Type": "multipart/form-data; boundary=xb"},
    )
    assert garbage.status_code == 400
    no_boundary = h.client.post(
        "/connections/submit", content=b"x", headers={**ORIGIN, "Content-Type": "multipart/form-data"}
    )
    assert no_boundary.status_code == 400
    assert h.backend.calls == [] and h.backend.attempts == {}


@pytest.mark.parametrize(
    ("declared", "status"),
    [(b"not-a-number", 400), (b"\xb2", 400), (b"9" * 5000, 413)],
)
def test_invalid_content_length_rejected(tmp_path: Path, declared: bytes, status: int) -> None:
    h = _harness(tmp_path)
    sid = h.sign_in()
    body, headers = _multipart([("credential_text", MATERIAL.encode(), None)])
    statuses: list[int] = []
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(int(message["status"]))
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    raw_headers = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    raw_headers += [
        (b"host", b"example.test"),
        (b"cookie", f"{h.auth.cookie}={sid}".encode()),
        (b"content-length", declared),
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "server": ("example.test", 443),
        "client": ("127.0.0.1", 1),
        "path": "/connections/submit",
        "raw_path": b"/connections/submit",
        "root_path": "",
        "query_string": b"",
        "headers": raw_headers,
    }
    asyncio.run(h.client.app(scope, receive, send))
    assert statuses == [status]
    assert b"synthetic-token" not in b"".join(chunks)
    assert h.backend.calls == [] and h.backend.attempts == {}


def test_required_group_refuses_submit_and_disconnect(tmp_path: Path) -> None:
    backend = _StoreBackend(tmp_path / "people")
    auth = _auth(tmp_path, required_group="mcp-example")
    conns = CredentialConnections(backend, _config(tmp_path), FORM, auth=auth)
    h = _Harness(TestClient(conns.build_app(), base_url=PUBLIC), backend, auth, subject_person_id(ISSUER, "user-1"))
    h.sign_in(groups=("someone-else",))
    assert _paste(h, MATERIAL).status_code == 401
    assert h.client.post("/connections/disconnect", headers=ORIGIN).status_code == 401
    assert backend.calls == [] and backend.attempts == {} and backend.disconnected == set()
    h.sign_in(groups=("mcp-example",))
    assert _paste(h, MATERIAL).status_code == 200
    assert backend.calls == [(h.person, MATERIAL, backend.attempts[h.person])]


def test_claim_mode_missing_and_valid_claim(tmp_path: Path) -> None:
    backend = _StoreBackend(tmp_path / "people")
    auth = _auth(tmp_path, claim_names=("person_id",))
    conns = CredentialConnections(backend, _config(tmp_path, subject_mode=False), FORM, auth=auth)
    h = _Harness(TestClient(conns.build_app(), base_url=PUBLIC), backend, auth, "alice")
    h.sign_in(claims={})
    assert h.client.get("/connections/", follow_redirects=False).status_code == 403
    assert _paste(h, MATERIAL).status_code == 403
    assert h.client.post("/connections/disconnect", headers=ORIGIN).status_code == 403
    assert backend.calls == [] and backend.attempts == {} and backend.disconnected == set()
    h.sign_in(claims={"person_id": "alice"})
    assert _paste(h, MATERIAL).status_code == 200
    assert backend.calls == [("alice", MATERIAL, backend.attempts["alice"])]
    assert backend.store("alice").load() is not None


def test_two_people_are_isolated(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    other = TestClient(h.client.app, base_url=PUBLIC)
    h.sign_in(sub="user-1")
    h.sign_in(sub="user-2", client=other)
    person_b = subject_person_id(ISSUER, "user-2")
    assert _paste(h, MATERIAL).status_code == 200
    body, headers = _multipart([("credential_text", b"b-token", None)])
    assert other.post("/connections/submit", content=body, headers=headers).status_code == 200
    assert other.post("/connections/disconnect", headers=ORIGIN, follow_redirects=False).status_code == 303
    stored_a = h.backend.store(h.person).load()
    assert stored_a is not None and stored_a.secret == MATERIAL
    assert h.backend.store(person_b).load() is None
    assert h.backend.disconnected == {person_b}
    assert {call[0] for call in h.backend.calls} == {h.person, person_b}
    page_a = h.client.get("/connections/")
    assert "Disconnect" in page_a.text


def test_browser_routes_wrap_credential_connections(tmp_path: Path) -> None:
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    from mcp_account_kit.connections import BrowserRoutes

    backend = _StoreBackend(tmp_path / "people")
    public = PUBLIC + "/sub"
    auth = _auth(tmp_path, public)
    conns = CredentialConnections(backend, _config(tmp_path, public_url=public), FORM, auth=auth)
    inner = Starlette(routes=[Route("/health", lambda _r: PlainTextResponse("ok"))])
    app = BrowserRoutes(inner, connections=conns, allowed_hosts=("example.test",))
    client = TestClient(app, base_url=PUBLIC)
    h = _Harness(client, backend, auth, subject_person_id(ISSUER, "user-1"))
    h.sign_in()
    body, headers = _multipart([("credential_text", MATERIAL.encode(), None)])
    bad = client.post("/sub/connections/submit", content=body, headers={**headers, "Host": "evil.example.test"})
    assert bad.status_code == 421
    assert backend.calls == [] and backend.attempts == {}
    assert client.get("/sub/", follow_redirects=False).headers["location"] == "/sub/connections/"
    ok = client.post("/sub/connections/submit", content=body, headers=headers)
    assert ok.status_code == 200
    assert ok.headers["cache-control"] == "no-store"
    assert backend.calls == [(h.person, MATERIAL, backend.attempts[h.person])]
    assert client.get("/health").text == "ok"


def test_truncated_multipart_body_rejected(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    body, headers = _multipart([("credential_text", MATERIAL.encode(), None)])
    truncated = body[: body.index(MATERIAL.encode()) + len(MATERIAL) // 2]
    response = h.client.post("/connections/submit", content=truncated, headers=headers, follow_redirects=False)
    assert response.status_code == 400
    assert h.backend.calls == []
    _assert_nothing_stored(h)


@pytest.mark.parametrize(
    "parts",
    [
        [("unexpected", b"x", None), ("credential_text", MATERIAL.encode(), None)],
        [("credential_text", MATERIAL.encode(), None), ("unexpected", b"x", "a.txt")],
    ],
)
def test_unknown_parts_rejected(tmp_path: Path, parts: list[tuple[str, bytes, str | None]]) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    assert _post_raw(h, parts).status_code == 400
    assert h.backend.calls == []
    _assert_nothing_stored(h)


def test_non_form_data_disposition_rejected(tmp_path: Path) -> None:
    h = _harness(tmp_path)
    h.sign_in()
    body, headers = _multipart([("credential_text", MATERIAL.encode(), None)])
    body = body.replace(b"Content-Disposition: form-data;", b"Content-Disposition: attachment;", 1)
    response = h.client.post("/connections/submit", content=body, headers=headers, follow_redirects=False)
    assert response.status_code == 400
    assert h.backend.calls == []


# --- CredentialForm.decode_file ------------------------------------------------------------------------------------


def _decoder(raw: bytes) -> str:
    if raw.startswith(b"PK"):
        return MATERIAL
    if raw == b"refuse":
        raise CredentialFileError("That archive has no credential file.")
    if raw == b"blank":
        return "  "
    if raw == b"big":
        return "x" * 5000
    if raw == b"boom":
        raise RuntimeError("secret-material-in-message")
    return raw.decode("utf-8")


def _decoding_harness(tmp_path: Path) -> _Harness:
    form = CredentialForm(title="Upload", instructions=(), accept=".txt,.zip", max_bytes=4096, decode_file=_decoder)
    h = _harness(tmp_path, form=form)
    h.sign_in()
    return h


def test_decode_file_turns_binary_upload_into_material(tmp_path: Path) -> None:
    h = _decoding_harness(tmp_path)
    resp = _upload(h, b"PK\x03\x04\xff\xfe binary")
    assert resp.status_code == 200
    assert h.backend.calls == [(h.person, MATERIAL, h.backend.attempts[h.person])]


def test_decode_file_refusal_message_is_shown(tmp_path: Path) -> None:
    h = _decoding_harness(tmp_path)
    resp = _upload(h, b"refuse")
    assert resp.status_code == 400
    assert "That archive has no credential file." in resp.text
    assert h.backend.calls == []
    _assert_nothing_stored(h)


def test_decode_file_unexpected_error_is_not_echoed(tmp_path: Path, caplog: Any) -> None:
    h = _decoding_harness(tmp_path)
    resp = _upload(h, b"boom")
    assert resp.status_code == 400
    assert "secret-material-in-message" not in resp.text
    assert "secret-material-in-message" not in caplog.text
    assert h.backend.calls == []


def test_decode_file_does_not_apply_to_pasted_text(tmp_path: Path) -> None:
    h = _decoding_harness(tmp_path)
    resp = _paste(h, "refuse")
    assert resp.status_code == 200
    assert h.backend.calls == [(h.person, "refuse", h.backend.attempts[h.person])]


def test_decode_file_still_bounded_by_max_bytes(tmp_path: Path) -> None:
    h = _decoding_harness(tmp_path)
    resp = _upload(h, b"PK" + b"x" * 5000)
    assert resp.status_code == 413
    assert h.backend.calls == []


@pytest.mark.parametrize(("raw", "status"), [(b"blank", 400), (b"big", 413)])
def test_decode_file_result_is_bounded_and_non_blank(tmp_path: Path, raw: bytes, status: int) -> None:
    h = _decoding_harness(tmp_path)
    resp = _upload(h, raw)
    assert resp.status_code == status
    assert h.backend.calls == []


def test_decode_file_runs_off_the_event_loop_thread(tmp_path: Path) -> None:
    import asyncio

    seen: list[bool] = []

    def decoder(raw: bytes) -> str:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            seen.append(True)  # worker thread: no running loop
        else:
            seen.append(False)
        return MATERIAL

    form = CredentialForm(title="Upload", instructions=(), max_bytes=4096, decode_file=decoder)
    h = _harness(tmp_path, form=form)
    h.sign_in()
    assert _upload(h, b"PK\x03\x04").status_code == 200
    assert seen == [True]
