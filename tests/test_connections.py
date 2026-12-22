from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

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
    assert not _host_allowed("example.com:8443", ("example.com",))
    assert not _host_allowed("example.com:evil.org", ("example.com",))
    assert _host_allowed("example.com:8443", ("example.com:*",))
    assert _host_allowed("[::1]:8080", ("[::1]:*",))
    assert _host_allowed("[::1]:8080", ("[::1]:8080",))
    assert not _host_allowed("[::1]:9999", ("[::1]:8080",))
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

    # Bad Host on WebSocket -> immediate 1008 policy violation close (never hangs)
    with (
        pytest.raises(WebSocketDisconnect) as ws_exc,
        client.websocket_connect("/connections/ws", headers={"Host": "evil.example.org"}),
    ):
        pass
    assert ws_exc.value.code == 1008

    # Root redirects to /connections/
    root = client.get("/", headers={"Host": "example.com"}, follow_redirects=False)
    assert root.status_code == 303
    assert root.headers["location"] == "/connections/"
    assert root.headers["cache-control"] == "no-store"

    # Bare /connections returns relative 303 (never 307 http:// downgrade) with Cache-Control: no-store
    bare = client.get("/connections", headers={"Host": "example.com"}, follow_redirects=False)
    assert bare.status_code == 303
    assert bare.headers["location"] == "/connections/"
    assert "http://" not in bare.headers["location"]
    assert bare.headers["cache-control"] == "no-store"

    # Unauthenticated /connections/ redirects 303 to /connections/login
    idx = client.get("/connections/", headers={"Host": "example.com"}, follow_redirects=False)
    assert idx.status_code == 303
    assert idx.headers["location"] == "/connections/login?automatic=1"
    assert idx.headers["cache-control"] == "no-store"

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
    assert disc.headers["location"] == "/connections/"
    assert disc.headers["cache-control"] == "no-store"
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


def test_duplicate_host_header_rejected_421(tmp_path: Path) -> None:
    import asyncio

    backend = _FakeBackend()
    conns = PersonalConnections(backend, _make_config(tmp_path), auth=_FakeAuth(ident=None))
    inner = Starlette(routes=[Route("/health", lambda _r: PlainTextResponse("ok"))])
    app = BrowserRoutes(inner, connections=conns, allowed_hosts=("example.com",))

    statuses: list[int] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.start":
            statuses.append(int(message["status"]))

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/connections/",
        "headers": [(b"host", b"evil.example"), (b"host", b"example.com")],
    }
    asyncio.run(app(scope, receive, send))
    assert statuses == [421]


def test_subpath_public_url_routes_and_missing_claim_fail_closed(tmp_path: Path) -> None:
    backend = _FakeBackend()
    cfg = PersonalConnectionsConfig(
        service_name="example",
        display_name="Example",
        intro_text="Sign in to Example.",
        env_prefix="EXAMPLE",
        public_url="https://example.com/sub",
        login_url="http://127.0.0.1:8080",
        login_token="t" * 32,
        state_dir=tmp_path,
        subject_mode=False,
    )
    # Missing claim in authorize() -> False, and in HTTP handlers -> 403
    missing_auth = _FakeAuth(ident={"sub": "user-3", "claims": {}})
    conns_missing = PersonalConnections(backend, cfg, auth=missing_auth)
    link = SimpleNamespace(context=SimpleNamespace(owner="alice", target="a1"))
    assert conns_missing.authorize(object(), link, "view") is False
    c_missing = TestClient(conns_missing.build_app(), base_url="http://example.com")
    assert c_missing.get("/sub/connections/", follow_redirects=False).status_code == 403

    # Valid claim on subpath works through BrowserRoutes
    valid_auth = _FakeAuth(ident={"sub": "user-3", "claims": {"person_id": "alice"}})
    conns = PersonalConnections(backend, cfg, auth=valid_auth)
    inner = Starlette(routes=[Route("/health", lambda _r: PlainTextResponse("ok"))])
    app = BrowserRoutes(inner, connections=conns, allowed_hosts=("example.com",))
    client = TestClient(app, base_url="http://example.com")

    root = client.get("/sub/", headers={"Host": "example.com"}, follow_redirects=False)
    assert root.status_code == 303
    assert root.headers["location"] == "/sub/connections/"

    idx = client.get("/sub/connections/", headers={"Host": "example.com"})
    assert idx.status_code == 200
    assert 'action="/sub/connections/start"' in idx.text
    assert 'action="/sub/connections/logout"' in idx.text

    disc = client.post("/sub/connections/disconnect", headers={"Host": "example.com"}, follow_redirects=False)
    assert disc.status_code == 303
    assert disc.headers["location"] == "/sub/connections/"


def test_configured_browser_auth_reads_env_account_claim(tmp_path: Path) -> None:
    cfg = PersonalConnectionsConfig(
        service_name="example",
        display_name="Example",
        intro_text="Sign in.",
        env_prefix="EXAMPLE",
        public_url="https://example.com/sub",
        login_url="http://127.0.0.1:8080",
        login_token="t" * 32,
        state_dir=tmp_path,
        subject_mode=False,
    )
    auth, claim = configured_browser_auth(
        cfg,
        env={
            "EXAMPLE_CONNECTIONS_ISSUER": "https://id.example.com",
            "EXAMPLE_CONNECTIONS_CLIENT_ID": "example-connections",
            "EXAMPLE_CONNECTIONS_ACCOUNT_CLAIM": "custom_uid",
        },
    )
    assert claim == "custom_uid"
    assert auth.home == "/sub/connections/"


def test_start_returns_require_fresh_response(tmp_path: Path) -> None:
    from starlette.responses import HTMLResponse

    class _StaleAuth(_FakeAuth):
        def require_fresh(self, _request: Any, **_kwargs: Any) -> Any:
            return HTMLResponse("Reauth required", status_code=403)

    backend = _FakeBackend()
    conns = PersonalConnections(backend, _make_config(tmp_path), auth=_StaleAuth(ident={"sub": "user-1"}))
    client = TestClient(conns.build_app(), base_url="http://example.com")
    resp = client.post("/connections/start", follow_redirects=False)
    assert resp.status_code == 403
    assert "Reauth required" in resp.text


def test_expired_session_post_invokes_auth_refused_and_never_redirects(tmp_path: Path) -> None:
    from starlette.responses import HTMLResponse

    refused_calls: list[str] = []

    class _RefusingAuth(_FakeAuth):
        def refused(self, request: Any) -> Any:
            refused_calls.append(str(request.url.path))
            return HTMLResponse("Session expired", status_code=403)

    backend = _FakeBackend()
    conns = PersonalConnections(backend, _make_config(tmp_path), auth=_RefusingAuth(ident=None))
    client = TestClient(conns.build_app(), base_url="http://example.com")

    start_resp = client.post("/connections/start", follow_redirects=False)
    assert start_resp.status_code == 403
    assert "Session expired" in start_resp.text

    disc_resp = client.post("/connections/disconnect", follow_redirects=False)
    assert disc_resp.status_code == 403
    assert "Session expired" in disc_resp.text

    assert refused_calls == ["/connections/start", "/connections/disconnect"]

    # Auth without refused() falls back to 403 Forbidden (never 303)
    fallback_conns = PersonalConnections(backend, _make_config(tmp_path), auth=_FakeAuth(ident=None))
    c_fallback = TestClient(fallback_conns.build_app(), base_url="http://example.com")
    assert c_fallback.post("/connections/start", follow_redirects=False).status_code == 403
    assert c_fallback.post("/connections/disconnect", follow_redirects=False).status_code == 403


def test_start_redirect_has_no_store_and_relay_page_text_wired(tmp_path: Path) -> None:
    from signin_window.page import PageIdentity

    identity = PageIdentity(service="example", version="1.0.0", source_revision="abc1234")
    cfg = PersonalConnectionsConfig(
        service_name="example",
        display_name="Example",
        intro_text="Sign in.",
        env_prefix="EXAMPLE",
        public_url="https://example.com/sub",
        login_url="http://127.0.0.1:8080",
        login_token="t" * 32,
        state_dir=tmp_path,
        subject_mode=True,
        page_identity=identity,
    )
    backend = _FakeBackend()
    conns = PersonalConnections(backend, cfg, auth=_FakeAuth(ident={"sub": "user-1"}))
    assert conns.relay.text.identity is identity
    assert conns.relay.text.return_url == "/sub/connections/"

    conns.relay.create = lambda _person, **_kwargs: SimpleNamespace(url="https://example.com/sub/connect/tok")
    client = TestClient(conns.build_app(), base_url="http://example.com")
    bare = client.get("/sub/connections", follow_redirects=False)
    assert bare.status_code == 303
    assert bare.headers["location"] == "/sub/connections/"
    assert bare.headers["cache-control"] == "no-store"

    start = client.post("/sub/connections/start", follow_redirects=False)
    assert start.status_code == 303
    assert start.headers["location"] == "https://example.com/sub/connect/tok"
    assert start.headers["cache-control"] == "no-store"


def test_a_finished_sign_in_is_saved_after_the_page_closes_and_shutdown_waits_for_the_relay(tmp_path: Path) -> None:
    """The host's lifespan runs the relay's: without it, only the open page would notice that a sign-in finished."""
    conns = PersonalConnections(_FakeBackend(), _make_config(tmp_path), auth=_FakeAuth(ident=None))
    events: list[str] = []

    @contextlib.asynccontextmanager
    async def relay_lifespan():
        events.append("relay up")
        try:
            yield
        finally:
            await asyncio.sleep(0.05)
            events.append("relay down")

    conns.relay.lifespan = relay_lifespan

    async def inner(scope, receive, send):
        assert scope["type"] == "lifespan"
        await receive()
        events.append("app up")
        await send({"type": "lifespan.startup.complete"})
        await receive()
        events.append("app down")
        await send({"type": "lifespan.shutdown.complete"})

    async def run() -> None:
        incoming = iter(["lifespan.startup", "lifespan.shutdown"])

        async def receive():
            return {"type": next(incoming)}

        async def send(message):
            events.append(message["type"])

        await BrowserRoutes(inner, connections=conns)({"type": "lifespan"}, receive, send)

    asyncio.run(run())
    assert events == [
        "relay up",
        "app up",
        "lifespan.startup.complete",
        "app down",
        "relay down",  # before the server is told it may exit
        "lifespan.shutdown.complete",
    ]
