"""Hosted personal-only Connections UI built on ``signin-window``.

``PersonalConnections`` hands over a provider session through a sign-in window (``BrowserAuth`` + ``Relay`` +
``LoginClient``); ``CredentialConnections`` accepts an uploaded or pasted credential for providers without a web
sign-in. Personal-only (never shared): only the authenticated OIDC owner can connect or disconnect
their own provider connection. Requires the ``[web]`` optional dependency group at runtime.
"""

from __future__ import annotations

import contextlib
import hashlib
import html
import logging
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

_log = logging.getLogger(__name__)


class ConnectionsConfigError(Exception):
    """Missing or invalid configuration for the hosted Connections UI."""


def subject_person_id(issuer: str, subject: str) -> str:
    """Stable, filesystem-safe person identifier derived from immutable ``(issuer, subject)``."""
    digest = hashlib.sha256(f"{issuer.rstrip('/')}\0{subject}".encode()).hexdigest()[:24]
    return f"sub-{digest}"


class ConnectionsAccountBackend(Protocol):
    """Provider-owned account store contract consumed by ``PersonalConnections``."""

    def ensure_person(
        self,
        person_id: str,
        *,
        identity: Any,
        label: str | None = None,
        explicit: bool = False,
    ) -> None: ...

    def is_disconnected(self, person_id: str) -> bool: ...

    def is_signed_in(self, person_id: str) -> bool: ...

    def begin_connect(self, person_id: str) -> str: ...

    def publish_session(
        self,
        person_id: str,
        *,
        user_agent: str,
        cookies: list[dict[str, Any]],
        provider_user_id: str | None = None,
        account_hint: str | None = None,
        expected_attempt: str | None = None,
    ) -> bool: ...

    def disconnect(self, person_id: str) -> None: ...


@dataclass(frozen=True)
class PersonalConnectionsConfig:
    """Configuration for ``PersonalConnections`` and ``configured_browser_auth``."""

    service_name: str
    display_name: str
    intro_text: str
    env_prefix: str
    public_url: str
    login_url: str
    login_token: str
    state_dir: Path
    issuer: str = ""
    client_id: str = ""
    required_group: str = ""
    subject_mode: bool = False
    account_claim: str = ""
    page_identity: Any = None
    cookie_name: str = ""


def configured_browser_auth(
    config: PersonalConnectionsConfig,
    env: Mapping[str, str] | None = None,
) -> tuple[Any, str | None]:
    """Build ``(BrowserAuth, account_claim)`` from ``PersonalConnectionsConfig`` and environment overrides."""
    from signin_window.oidc import BrowserAuth, OIDCConfig

    source = os.environ if env is None else env
    prefix = config.env_prefix
    if not config.public_url:
        raise ConnectionsConfigError(f"{prefix}_PUBLIC_URL is required for Connections")
    try:
        issuer = (config.issuer or source[f"{prefix}_CONNECTIONS_ISSUER"]).rstrip("/")
        client_id = config.client_id or source[f"{prefix}_CONNECTIONS_CLIENT_ID"]
        if not issuer or not client_id:
            raise KeyError("issuer or client_id empty")
        claim = (
            None
            if config.subject_mode
            else (config.account_claim or source.get(f"{prefix}_CONNECTIONS_ACCOUNT_CLAIM", "person_id"))
        )
        required_group = config.required_group or source.get(
            f"{prefix}_CONNECTIONS_GROUP",
            f"mcp-{config.service_name}",
        )
        cookie_name = config.cookie_name or f"__Host-{config.service_name}-connections"
        auth = BrowserAuth(
            OIDCConfig(
                issuer,
                client_id,
                config.public_url,
                config.state_dir / "browser-sessions",
                cookie_name=cookie_name,
                required_group=required_group,
                claim_names=() if claim is None else (claim,),
            ),
            identity=config.page_identity,
            home="/connections/",
        )
        return auth, claim
    except (ValueError, KeyError, OSError):
        raise ConnectionsConfigError(
            f"Configure {prefix}_CONNECTIONS_ISSUER and {prefix}_CONNECTIONS_CLIENT_ID for browser sign-in"
        ) from None


class _OwnerBackend(Protocol):
    """Backend methods shared by every personal Connections flow."""

    def ensure_person(
        self,
        person_id: str,
        *,
        identity: Any,
        label: str | None = None,
        explicit: bool = False,
    ) -> None: ...

    def is_disconnected(self, person_id: str) -> bool: ...

    def is_signed_in(self, person_id: str) -> bool: ...

    def disconnect(self, person_id: str) -> None: ...


class _OwnerConnections[B: _OwnerBackend]:
    """OIDC identity, person resolution, refusal and disconnect shared by the personal Connections flows."""

    def __init__(
        self,
        backend: B,
        config: PersonalConnectionsConfig,
        *,
        auth: Any | None,
        claim: str | None,
    ) -> None:
        self.backend = backend
        self.config = config
        if auth is None:
            auth, resolved_claim = configured_browser_auth(config)
            if claim is None:
                claim = resolved_claim
        elif claim is None and not config.subject_mode:
            claim = config.account_claim or "person_id"
        self.auth = auth
        self.claim = claim
        self.prefix = urlsplit(config.public_url).path.rstrip("/")
        self.path = self.prefix + "/connections/"

    def _person_id(self, ident: dict[str, Any]) -> str:
        if self.config.subject_mode:
            sub = ident.get("subject") or ident.get("sub")
            if not sub:
                raise ConnectionsConfigError("OIDC session missing subject")
            return subject_person_id(self.auth.config.issuer, str(sub))
        raw_claims = ident.get("claims")
        claims: dict[str, Any] = raw_claims if isinstance(raw_claims, dict) else {}
        claim_name = self.claim or "person_id"
        claim_val = claims.get(claim_name) or ident.get(claim_name)
        if not claim_val:
            raise ConnectionsConfigError(f"OIDC session missing {claim_name} claim")
        return str(claim_val)

    def _identity(self, ident: dict[str, Any]) -> Any:
        from account_connections.people import Identity

        sub = ident.get("subject") or ident.get("sub") or ""
        return Identity(self.auth.config.issuer, str(sub))

    def _app(self, routes: list[Any]) -> Any:
        from starlette.applications import Starlette
        from starlette.routing import Route

        root_path = f"{self.prefix}/" if self.prefix else "/"
        conn_prefix = f"{self.prefix}/connections"
        app: Any = Starlette(
            routes=[
                Route(root_path, self._root, methods=["GET"]),
                Route(conn_prefix, self._root, methods=["GET"]),
                Route(f"{conn_prefix}/disconnect", self._disconnect, methods=["POST"]),
                *routes,
                *self.auth.routes(conn_prefix),
            ]
        )
        wrap = getattr(self.auth, "middleware", None)
        return wrap(app) if callable(wrap) else app

    def _refused(self, request: Any) -> Any:
        refused = getattr(self.auth, "refused", None)
        if callable(refused):
            return refused(request)
        from starlette.responses import HTMLResponse

        return HTMLResponse("Forbidden", status_code=403)

    async def _root(self, _request: Any) -> Any:
        from starlette.responses import RedirectResponse

        return RedirectResponse(url=self.path, status_code=303, headers={"Cache-Control": "no-store"})

    async def _disconnect(self, request: Any) -> Any:
        from starlette.responses import HTMLResponse, RedirectResponse

        ident = self.auth.identity(request)
        if not isinstance(ident, dict) or not self.auth.origin_ok(request):
            return self._refused(request)
        try:
            person = self._person_id(ident)
        except ConnectionsConfigError:
            return HTMLResponse("Forbidden", status_code=403)
        self.backend.disconnect(person)
        return RedirectResponse(url=self.path, status_code=303, headers={"Cache-Control": "no-store"})


class PersonalConnections(_OwnerConnections[ConnectionsAccountBackend]):
    """OIDC-guarded personal-only Connections page + ``signin-window`` Relay wired to a backend."""

    def __init__(
        self,
        backend: ConnectionsAccountBackend,
        config: PersonalConnectionsConfig,
        *,
        auth: Any | None = None,
        claim: str | None = None,
        client: Any | None = None,
    ) -> None:
        from signin_window.client import LoginClient
        from signin_window.page import PageText
        from signin_window.relay import Relay

        prefix = config.env_prefix
        if not config.public_url or not config.login_url or not config.login_token:
            raise ConnectionsConfigError(
                f"Connections requires {prefix}_PUBLIC_URL, {prefix}_LOGIN_URL, and {prefix}_LOGIN_TOKEN"
            )
        super().__init__(backend, config, auth=auth, claim=claim)
        self.client = client or LoginClient(config.login_url, config.login_token)
        self.relay = Relay(
            self.client,
            config.public_url.rstrip("/") + "/connect",
            authorize=self.authorize,
            on_signed_in=self.on_signed_in,
            text=PageText(
                service=config.display_name,
                reconnect=True,
                identity=config.page_identity,
                return_url=self.path,
            ),
        )

    def authorize(self, connection: Any, link: Any, _action: str) -> bool:
        ident = self.auth.identity(connection)
        if not isinstance(ident, dict):
            return False
        owner = getattr(getattr(link, "context", None), "owner", "")
        if not owner:
            return False
        try:
            return owner == self._person_id(ident)
        except ConnectionsConfigError:
            return False

    def on_signed_in(self, link: Any, session_payload: dict[str, Any]) -> str:
        ctx = getattr(link, "context", None)
        owner = getattr(ctx, "owner", "")
        attempt = str(getattr(ctx, "target", "") or "").strip()
        if not owner or not attempt:
            return "failed"
        ok = self.backend.publish_session(
            owner,
            user_agent=str(session_payload.get("user_agent") or ""),
            cookies=list(session_payload.get("cookies") or []),
            provider_user_id=str(session_payload.get("provider_user_id") or "") or None,
            account_hint=str(session_payload.get("account_hint") or "") or None,
            expected_attempt=attempt,
        )
        return "connected" if ok else "failed"

    def build_app(self) -> Any:
        from starlette.routing import Route

        conn_prefix = f"{self.prefix}/connections"
        return self._app(
            [
                Route(f"{conn_prefix}/", self._index, methods=["GET"]),
                Route(f"{conn_prefix}/start", self._start, methods=["POST"]),
                *self.relay.routes(f"{self.prefix}/connect"),
            ]
        )

    async def _index(self, request: Any) -> Any:
        from signin_window.connections import badge
        from signin_window.connections import page as connection_page
        from starlette.responses import HTMLResponse, RedirectResponse

        ident = self.auth.identity(request)
        if not isinstance(ident, dict):
            return RedirectResponse(
                url=f"{self.path}login?automatic=1", status_code=303, headers={"Cache-Control": "no-store"}
            )
        try:
            person = self._person_id(ident)
        except ConnectionsConfigError:
            return HTMLResponse("Forbidden", status_code=403)
        self.backend.ensure_person(person, identity=self._identity(ident), label=ident.get("label"))
        disconnected = self.backend.is_disconnected(person)
        signed_in = self.backend.is_signed_in(person) and not disconnected
        status_badge = badge("Connected", "ok") if signed_in else badge("Not connected", "neutral")
        display = html.escape(self.config.display_name)
        button_label = f"Reconnect {display}" if signed_in else f"Connect {display}"
        safe_path = html.escape(self.path, quote=True)
        body = (
            f'<article><div class="card-head"><h2>{display} account</h2>{status_badge}</div>'
            f'<div class="actions">'
            f'<form method="post" action="{safe_path}start">'
            f'<button type="submit">{button_label}</button></form>'
        )
        if signed_in:
            body += (
                f'<form method="post" action="{safe_path}disconnect">'
                '<button type="submit" class="secondary">Disconnect</button></form>'
            )
        body += (
            f'<form method="post" action="{safe_path}logout">'
            '<button type="submit" class="secondary">Sign out</button></form>'
            "</div></article>"
        )
        return HTMLResponse(
            connection_page(
                self.config.display_name,
                body,
                intro=self.config.intro_text,
                login_url=f"{self.path}login",
                suite=self.auth.suite(request),
                identity=self.config.page_identity,
            ),
            headers={"Cache-Control": "no-store"},
        )

    async def _start(self, request: Any) -> Any:
        from signin_window.relay import AttemptContext, LinkLimited
        from starlette.concurrency import run_in_threadpool
        from starlette.responses import HTMLResponse, RedirectResponse

        ident = self.auth.identity(request)
        if not isinstance(ident, dict) or not self.auth.origin_ok(request):
            return self._refused(request)
        stale = self.auth.require_fresh(
            request,
            max_age=300,
            next=self.path,
            action=f"connect {self.config.display_name}",
        )
        if stale is not None:
            return stale
        try:
            person = self._person_id(ident)
        except ConnectionsConfigError:
            return HTMLResponse("Forbidden", status_code=403)
        self.backend.ensure_person(person, identity=self._identity(ident), label=ident.get("label"), explicit=True)
        attempt = self.backend.begin_connect(person)
        try:
            link = await run_in_threadpool(
                lambda: self.relay.create(
                    person,
                    context=AttemptContext(owner=person, requester=person, target=attempt),
                )
            )
        except LinkLimited:
            return HTMLResponse("Too many sign-in attempts; wait a few minutes and try again.", status_code=429)
        return RedirectResponse(url=link.url, status_code=303, headers={"Cache-Control": "no-store"})


@dataclass(frozen=True)
class CredentialResult:
    """Outcome of validating and storing an uploaded credential.

    ``message`` is shown to the person (HTML-escaped); it must never contain the credential itself.
    """

    ok: bool
    message: str


@dataclass(frozen=True)
class CredentialForm:
    """Display text and limits for the ``CredentialConnections`` upload form."""

    title: str
    instructions: tuple[str, ...]
    file_label: str = "Upload file"
    paste_label: str = "Or paste"
    accept: str = ".txt"
    max_bytes: int = 1_048_576
    # Optional: turn the uploaded file's raw bytes (at most ``max_bytes``) into the credential text, e.g. pick one
    # member out of a ZIP export. Raise ``CredentialFileError`` with a person-safe message to refuse the file; any
    # other exception is reported as unreadable. It runs in a worker thread and must bound its own work; its result
    # is refused when blank or larger than ``max_bytes``. Pasted text is always strict UTF-8. ``None``: strict UTF-8.
    decode_file: Callable[[bytes], str] | None = None


class CredentialFileError(ValueError):
    """Raised by ``CredentialForm.decode_file`` to refuse an upload; the message is shown to the person."""


class CredentialConnectionsBackend(Protocol):
    """Provider-owned account store contract consumed by ``CredentialConnections``."""

    def ensure_person(
        self,
        person_id: str,
        *,
        identity: Any,
        label: str | None = None,
        explicit: bool = False,
    ) -> None: ...

    def is_disconnected(self, person_id: str) -> bool: ...

    def is_signed_in(self, person_id: str) -> bool: ...

    def begin_connect(self, person_id: str) -> str: ...

    def publish_credential(self, person_id: str, *, material: str, expected_attempt: str) -> CredentialResult: ...

    def disconnect(self, person_id: str) -> None: ...


# Room for multipart framing and the empty sibling field on top of ``CredentialForm.max_bytes``.
_FORM_OVERHEAD = 16 * 1024


class _SubmitRejected(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


_MAX_PARTS = 4
_UNREADABLE = "The upload could not be read."


@dataclass
class _Part:
    name: str
    is_file: bool
    data: bytearray = field(default_factory=bytearray)


_CREDENTIAL_FIELDS = frozenset({"credential_file", "credential_text"})


class _CredentialParts:
    """``python-multipart`` callbacks that keep every part in memory (never a temporary file).

    The caller bounds the whole body, so memory use is bounded too. At most ``_MAX_PARTS`` parts and one file part.
    """

    def __init__(self) -> None:
        self.parts: list[_Part] = []
        self._header_name = b""
        self._header_value = b""
        self._disposition = b""
        self.ended = False

    def callbacks(self) -> Any:
        return {
            "on_part_begin": self._part_begin,
            "on_header_field": self._header_field,
            "on_header_value": self._header_value_cb,
            "on_header_end": self._header_end,
            "on_headers_finished": self._headers_finished,
            "on_part_data": self._part_data,
            "on_end": self._end,
        }

    def _end(self) -> None:
        self.ended = True

    def _part_begin(self) -> None:
        self._disposition = b""

    def _header_field(self, data: bytes, start: int, end: int) -> None:
        self._header_name += data[start:end]

    def _header_value_cb(self, data: bytes, start: int, end: int) -> None:
        self._header_value += data[start:end]

    def _header_end(self) -> None:
        if self._header_name.lower() == b"content-disposition":
            self._disposition = self._header_value
        self._header_name = self._header_value = b""

    def _headers_finished(self) -> None:
        from python_multipart.multipart import parse_options_header

        kind, options = parse_options_header(self._disposition)
        try:
            name = options[b"name"].decode("utf-8")
        except (KeyError, UnicodeDecodeError):
            raise _SubmitRejected(400, _UNREADABLE) from None
        if kind != b"form-data" or name not in _CREDENTIAL_FIELDS:
            raise _SubmitRejected(400, _UNREADABLE)
        is_file = b"filename" in options
        if not name or len(self.parts) >= _MAX_PARTS or (is_file and any(p.is_file for p in self.parts)):
            raise _SubmitRejected(400, _UNREADABLE)
        self.parts.append(_Part(name, is_file))

    def _part_data(self, data: bytes, start: int, end: int) -> None:
        if not self.parts:
            raise _SubmitRejected(400, _UNREADABLE)
        self.parts[-1].data += data[start:end]


class CredentialConnections(_OwnerConnections[CredentialConnectionsBackend]):
    """OIDC-guarded personal-only Connections page where the owner uploads or pastes a provider credential.

    For providers without a web sign-in: the backend validates the submitted material with the provider and
    stores it. No sign-in window or login service is involved, so ``login_url``/``login_token`` may be empty.
    The material is never logged or echoed back.
    """

    def __init__(
        self,
        backend: CredentialConnectionsBackend,
        config: PersonalConnectionsConfig,
        form: CredentialForm,
        *,
        auth: Any | None = None,
        claim: str | None = None,
    ) -> None:
        if not config.public_url:
            raise ConnectionsConfigError(f"Connections requires {config.env_prefix}_PUBLIC_URL")
        if form.max_bytes < 1:
            raise ValueError("CredentialForm.max_bytes must be positive")
        super().__init__(backend, config, auth=auth, claim=claim)
        self.form = form

    def build_app(self) -> Any:
        from starlette.routing import Route

        conn_prefix = f"{self.prefix}/connections"
        return self._app(
            [
                Route(f"{conn_prefix}/", self._index, methods=["GET"]),
                Route(f"{conn_prefix}/submit", self._submit, methods=["POST"]),
            ]
        )

    def _render(self, request: Any, person: str, *, status: int = 200, notice: str = "", ok: bool = False) -> Any:
        from signin_window.connections import badge
        from signin_window.connections import page as connection_page
        from starlette.responses import HTMLResponse

        disconnected = self.backend.is_disconnected(person)
        signed_in = self.backend.is_signed_in(person) and not disconnected
        status_badge = badge("Connected", "ok") if signed_in else badge("Not connected", "neutral")
        display = html.escape(self.config.display_name)
        form = self.form
        safe_path = html.escape(self.path, quote=True)
        body = f'<article><div class="card-head"><h2>{display} account</h2>{status_badge}</div>'
        if notice:
            tone = "ok" if ok else "bad"
            body += f'<p class="notice {tone}" role="status">{html.escape(notice)}</p>'
        steps = "".join(f"<li>{html.escape(step)}</li>" for step in form.instructions)
        body += (
            f"<h3>{html.escape(form.title)}</h3>"
            + (f"<ol>{steps}</ol>" if steps else "")
            + f'<form method="post" action="{safe_path}submit" enctype="multipart/form-data">'
            f"<p><label>{html.escape(form.file_label)}<br>"
            f'<input type="file" name="credential_file" accept="{html.escape(form.accept, quote=True)}"></label></p>'
            f"<p><label>{html.escape(form.paste_label)}<br>"
            '<textarea name="credential_text" rows="6" autocomplete="off" spellcheck="false"></textarea>'
            "</label></p>"
            f'<button type="submit">{"Replace" if signed_in else "Connect"} {display}</button></form>'
            '<div class="actions">'
        )
        if signed_in:
            body += (
                f'<form method="post" action="{safe_path}disconnect">'
                '<button type="submit" class="secondary">Disconnect</button></form>'
            )
        body += (
            f'<form method="post" action="{safe_path}logout">'
            '<button type="submit" class="secondary">Sign out</button></form>'
            "</div></article>"
        )
        return HTMLResponse(
            connection_page(
                self.config.display_name,
                body,
                intro=self.config.intro_text,
                login_url=f"{self.path}login",
                suite=self.auth.suite(request),
                identity=self.config.page_identity,
            ),
            status_code=status,
            headers={"Cache-Control": "no-store"},
        )

    async def _index(self, request: Any) -> Any:
        from starlette.responses import HTMLResponse, RedirectResponse

        ident = self.auth.identity(request)
        if not isinstance(ident, dict):
            return RedirectResponse(
                url=f"{self.path}login?automatic=1", status_code=303, headers={"Cache-Control": "no-store"}
            )
        try:
            person = self._person_id(ident)
        except ConnectionsConfigError:
            return HTMLResponse("Forbidden", status_code=403)
        self.backend.ensure_person(person, identity=self._identity(ident), label=ident.get("label"))
        return self._render(request, person)

    async def _read_material(self, request: Any) -> str:
        """Parse the bounded multipart body in memory and return exactly one strictly decoded credential.

        Raises ``_SubmitRejected`` (400 malformed or not UTF-8, 413 too large). Only ``multipart/form-data`` is
        accepted, so every value arrives as raw bytes and is decoded here without lossy fallbacks.
        """
        from python_multipart import MultipartParser
        from python_multipart.exceptions import FormParserError
        from python_multipart.multipart import parse_options_header

        max_bytes = self.form.max_bytes
        too_large = _SubmitRejected(413, f"The credential is larger than {max_bytes} bytes.")
        media_type, params = parse_options_header(request.headers.get("content-type", ""))
        boundary = params.get(b"boundary")
        if media_type != b"multipart/form-data" or not boundary:
            raise _SubmitRejected(400, "Submit the form on this page.")
        limit = max_bytes + _FORM_OVERHEAD
        declared = request.headers.getlist("content-length")
        if declared:
            value = declared[0]
            if len(declared) != 1 or not value or not (value.isascii() and value.isdigit()):
                raise _SubmitRejected(400, _UNREADABLE)
            if len(value) > 18 or int(value) > limit:
                raise too_large
        collected = _CredentialParts()
        parser = MultipartParser(boundary, collected.callbacks())
        received = 0
        try:
            async for chunk in request.stream():
                received += len(chunk)
                if received > limit:
                    raise too_large
                parser.write(chunk)
            parser.finalize()
        except FormParserError:
            raise _SubmitRejected(400, _UNREADABLE) from None
        if not collected.ended:
            raise _SubmitRejected(400, _UNREADABLE)
        by_name: dict[str, list[_Part]] = {}
        for part in collected.parts:
            by_name.setdefault(part.name, []).append(part)
        files = by_name.get("credential_file", [])
        texts = by_name.get("credential_text", [])
        if len(files) > 1 or len(texts) > 1:
            raise _SubmitRejected(400, "Send one credential at a time.")
        # An empty file input may arrive as an empty plain field; any other plain value is not an upload.
        if (files and not files[0].is_file and files[0].data) or (texts and texts[0].is_file):
            raise _SubmitRejected(400, _UNREADABLE)
        decoded: list[str] = []
        for kind, parts in (("file", files), ("text", texts)):
            raw = bytes(parts[0].data) if parts else b""
            if len(raw) > max_bytes:
                raise too_large
            if kind == "file" and raw and self.form.decode_file is not None:
                from starlette.concurrency import run_in_threadpool

                decoded.append(await run_in_threadpool(self._decode_file, raw))
                continue
            try:
                decoded.append(raw.decode("utf-8-sig"))
            except UnicodeDecodeError:
                raise _SubmitRejected(400, "The credential is not UTF-8 text.") from None
        from_file, from_text = decoded
        has_file, has_text = bool(from_file.strip()), bool(from_text.strip())
        if has_file == has_text:
            raise _SubmitRejected(400, "Upload a file or paste the credential, not both.")
        return from_file if has_file else from_text

    def _decode_file(self, raw: bytes) -> str:
        """Apply ``CredentialForm.decode_file``; never echo the material or an unexpected exception's text."""
        assert self.form.decode_file is not None
        try:
            text = self.form.decode_file(raw)
        except CredentialFileError as exc:
            raise _SubmitRejected(400, str(exc) or _UNREADABLE) from None
        except Exception as exc:
            _log.warning("credential file decoder failed: %s", type(exc).__name__)
            raise _SubmitRejected(400, _UNREADABLE) from None
        if not isinstance(text, str) or not text.strip():
            raise _SubmitRejected(400, _UNREADABLE)
        if len(text.encode("utf-8")) > self.form.max_bytes:
            raise _SubmitRejected(413, f"The credential is larger than {self.form.max_bytes} bytes.")
        return text

    async def _submit(self, request: Any) -> Any:
        from starlette.concurrency import run_in_threadpool
        from starlette.responses import HTMLResponse

        ident = self.auth.identity(request)
        if not isinstance(ident, dict) or not self.auth.origin_ok(request):
            return self._refused(request)
        stale = self.auth.require_fresh(
            request,
            max_age=300,
            next=self.path,
            action=f"connect {self.config.display_name}",
        )
        if stale is not None:
            return stale
        try:
            person = self._person_id(ident)
        except ConnectionsConfigError:
            return HTMLResponse("Forbidden", status_code=403)
        try:
            material = await self._read_material(request)
        except _SubmitRejected as exc:
            return self._render(request, person, status=exc.status, notice=exc.message)
        self.backend.ensure_person(person, identity=self._identity(ident), label=ident.get("label"), explicit=True)
        attempt = self.backend.begin_connect(person)
        try:
            result = await run_in_threadpool(
                lambda: self.backend.publish_credential(person, material=material, expected_attempt=attempt)
            )
        except Exception as exc:
            # Exception text may quote the material: record the type only.
            _log.warning("credential publish failed: %s", type(exc).__name__)
            result = None
        if not isinstance(result, CredentialResult):
            return self._render(
                request,
                person,
                status=502,
                notice=f"{self.config.display_name} could not check the credential. Nothing was saved; try again.",
            )
        return self._render(request, person, status=200 if result.ok else 422, notice=result.message, ok=result.ok)


def _split_host_header(host: str) -> tuple[str, str | None] | None:
    clean = host.strip().lower()
    if not clean or any(ch.isspace() for ch in clean):
        return None
    if clean.startswith("["):
        end = clean.find("]")
        if end < 2:
            return None
        hostname = clean[: end + 1]
        rest = clean[end + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None
        port = rest[1:]
        return (hostname, port) if port.isdigit() else None
    if ":" not in clean:
        return clean, None
    hostname, port = clean.split(":", 1)
    if not hostname or not port.isdigit():
        return None
    return hostname, port


def _host_allowed(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    if not allowed_hosts:
        return True
    parsed = _split_host_header(host)
    if parsed is None:
        return False
    hostname, port = parsed
    clean = f"{hostname}:{port}" if port is not None else hostname
    for pattern in allowed_hosts:
        pat = pattern.strip().lower()
        if not pat:
            continue
        if pat.endswith(":*"):
            if hostname == pat[:-2]:
                return True
        elif clean == pat:
            return True
    return False


class BrowserRoutes:
    """ASGI middleware routing ``/``, ``/connections/*``, and ``/connect/*`` with ``Host`` header validation."""

    def __init__(
        self,
        app: Any,
        *,
        connections: PersonalConnections | CredentialConnections,
        allowed_hosts: tuple[str, ...] = (),
    ) -> None:
        self.app = app
        self.connections = connections
        self.browser_app = connections.build_app()
        self.allowed_hosts = tuple(allowed_hosts)
        prefix = connections.prefix
        self._root = f"{prefix}/" if prefix else "/"
        self._prefixes = (
            f"{prefix}/connections",
            f"{prefix}/connect",
        )

    def _matches(self, path: str) -> bool:
        return path == self._root or any(path == p or path.startswith(p + "/") for p in self._prefixes)

    async def _run_lifespan(self, relay: Any, scope: dict[str, Any], receive: Any, send: Any) -> None:
        """Run the relay for as long as the host runs: it follows open sign-in windows without their page, and
        closes them on shutdown, before the server hears that it may exit."""
        async with contextlib.AsyncExitStack() as running:
            await running.enter_async_context(relay.lifespan())

            async def forward(message: dict[str, Any]) -> None:
                if message["type"].startswith("lifespan.shutdown."):
                    await running.aclose()
                await send(message)

            await self.app(scope, receive, forward)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "lifespan" and isinstance(self.connections, PersonalConnections):
            await self._run_lifespan(self.connections.relay, scope, receive, send)
            return
        if scope.get("type") in ("http", "websocket") and self._matches(str(scope.get("path") or "")):
            if self.allowed_hosts:
                hosts = [
                    v.decode("latin-1")
                    for k, v in (scope.get("headers") or ())
                    if k.decode("latin-1").lower() == "host"
                ]
                if len(hosts) != 1 or not _host_allowed(hosts[0], self.allowed_hosts):
                    if scope.get("type") == "http":
                        from starlette.responses import Response

                        resp = Response("Misdirected Request", status_code=421)
                        await resp(scope, receive, send)
                    elif scope.get("type") == "websocket":
                        await send({"type": "websocket.close", "code": 1008})
                    return
            await self.browser_app(scope, receive, send)
            return
        await self.app(scope, receive, send)
