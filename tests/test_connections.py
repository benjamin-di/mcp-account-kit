from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from mcp_account_kit.connections import (
    BrowserRoutes,
    ConnectionsConfigError,
    PersonalConnections,
    PersonalConnectionsConfig,
    _host_allowed,
    configured_browser_auth,
    subject_person_id,
)


@dataclass
class _FakeBackend:
    signed_in: dict[str, bool] = field(default_factory=dict)
    disconnected: dict[str, bool] = field(default_factory=dict)
    attempts: dict[str, str] = field(default_factory=dict)
    published: list[tuple[str, str | None]] = field(default_factory=list)

    def ensure_person(
        self,
        person_id: str,
        *,
        identity: Any,
        label: str | None = None,
        explicit: bool = False,
    ) -> None:
        self.signed_in.setdefault(person_id, False)

    def is_disconnected(self, person_id: str) -> bool:
        return self.disconnected.get(person_id, False)

    def is_signed_in(self, person_id: str) -> bool:
        return self.signed_in.get(person_id, False)

    def begin_connect(self, person_id: str) -> str:
        attempt = "attempt-1"
        self.attempts[person_id] = attempt
        return attempt

    def publish_session(
        self,
        person_id: str,
        *,
        user_agent: str,
        cookies: list[dict[str, Any]],
        provider_user_id: str | None = None,
        account_hint: str | None = None,
        expected_attempt: str | None = None,
    ) -> bool:
        self.published.append((person_id, expected_attempt))
        if expected_attempt != self.attempts.get(person_id):
            return False
        self.disconnected[person_id] = False
        self.signed_in[person_id] = True
        return True

    def disconnect(self, person_id: str) -> None:
        self.disconnected[person_id] = True
        self.signed_in[person_id] = False


class _FakeAuth:
    def __init__(self, ident: dict[str, Any] | None = None, *, origin_valid: bool = True) -> None:
        self._ident = ident
        self._origin_valid = origin_valid
        self.config = SimpleNamespace(issuer="https://id.example.com")

    def identity(self, _request: Any) -> dict[str, Any] | None:
        return self._ident

    def origin_ok(self, _request: Any) -> bool:
        return self._origin_valid

    def require_fresh(self, _request: Any, **_kwargs: Any) -> Any:
        return None

    def suite(self, _request: Any) -> Any:
        return None

    def routes(self, _prefix: str = "/connections") -> list[Any]:
        return []

    def middleware(self, app: Any) -> Any:
        return app


def _make_config(tmp_path: Path) -> PersonalConnectionsConfig:
    return PersonalConnectionsConfig(
        service_name="example",
        display_name="Example",
        intro_text="Sign in to Example in a private browser window.",
        env_prefix="EXAMPLE",
        public_url="https://example.com",
        login_url="http://127.0.0.1:8080",
        login_token="t" * 32,
        state_dir=tmp_path,
        subject_mode=True,
    )


def test_subject_person_id_stable() -> None:
    pid1 = subject_person_id("https://id.example.com/", "user-123")
    pid2 = subject_person_id("https://id.example.com", "user-123")
    assert pid1 == pid2
    assert pid1.startswith("sub-")
    assert len(pid1) == 28


def test_host_allowed_patterns() -> None:
    assert _host_allowed("example.com", ("example.com",))
    assert _host_allowed("example.com:8443", ("example.com:*",))
    assert not _host_allowed("evil.example.org", ("example.com",))
    assert not _host_allowed("", ("example.com",))
    assert _host_allowed("anything.local", ())


def test_browser_routes_host_validation_and_unauthenticated_redirect(tmp_path: Path) -> None:
    backend = _FakeBackend()
    auth = _FakeAuth(ident=None)
    conns = PersonalConnections(backend, _make_config(tmp_path), auth=auth)
    inner = Starlette(routes=[Route("/health", lambda _r: PlainTextResponse("ok"))])
    app = BrowserRoutes(inner, connections=conns, allowed_hosts=("example.com",))

    client = TestClient(app, base_url="http://example.com")
    # Bad Host -> 421 Misdirected Request
    bad = client.get("/connections/", headers={"Host": "evil.example.org"}, follow_redirects=False)
    assert bad.status_code == 421

    # Root redirects to /connections/
    root = client.get("/", headers={"Host": "example.com"}, follow_redirects=False)
    assert root.status_code == 303
    assert root.headers["location"] == "/connections/"

    # Unauthenticated /connections/ redirects 303 to /connections/login
    idx = client.get("/connections/", headers={"Host": "example.com"}, follow_redirects=False)
    assert idx.status_code == 303
    assert idx.headers["location"] == "/connections/login"

    # Non-browser route passes through to inner app
    health = client.get("/health", headers={"Host": "other.local"})
    assert health.status_code == 200
    assert health.text == "ok"


def test_authenticated_index_origin_check_and_disconnect(tmp_path: Path) -> None:
    backend = _FakeBackend()
    ident = {"sub": "user-1", "label": "User One"}
    person = subject_person_id("https://id.example.com", "user-1")
    backend.signed_in[person] = True

    # Bad origin -> 403
    bad_origin_conns = PersonalConnections(backend, _make_config(tmp_path), auth=_FakeAuth(ident, origin_valid=False))
    c_bad = TestClient(bad_origin_conns.build_app(), base_url="http://example.com")
    assert c_bad.post("/connections/start", follow_redirects=False).status_code == 403
    assert c_bad.post("/connections/disconnect", follow_redirects=False).status_code == 403

    # Good origin -> index renders & disconnect flips state
    good_conns = PersonalConnections(backend, _make_config(tmp_path), auth=_FakeAuth(ident, origin_valid=True))
    c_good = TestClient(good_conns.build_app(), base_url="http://example.com")
    page = c_good.get("/connections/")
    assert page.status_code == 200
    assert "Example account" in page.text
    assert "Disconnect" in page.text

    disc = c_good.post("/connections/disconnect", follow_redirects=False)
    assert disc.status_code == 303
    assert backend.is_disconnected(person) is True


def test_on_signed_in_and_configured_browser_auth_errors(tmp_path: Path) -> None:
    backend = _FakeBackend()
    ident = {"sub": "user-2"}
    person = subject_person_id("https://id.example.com", "user-2")
    conns = PersonalConnections(backend, _make_config(tmp_path), auth=_FakeAuth(ident))
    attempt = backend.begin_connect(person)
    link = SimpleNamespace(context=SimpleNamespace(owner=person, target=attempt))

    assert conns.authorize(object(), link, "view") is True
    assert conns.on_signed_in(link, {"user_agent": "UA", "cookies": []}) == "connected"
    assert backend.is_signed_in(person) is True

    stale_link = SimpleNamespace(context=SimpleNamespace(owner=person, target="wrong-attempt"))
    assert conns.on_signed_in(stale_link, {"user_agent": "UA", "cookies": []}) == "failed"

    with pytest.raises(ConnectionsConfigError, match="EXAMPLE_CONNECTIONS_ISSUER"):
        configured_browser_auth(_make_config(tmp_path), env={})
