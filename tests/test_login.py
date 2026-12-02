from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_account_kit.login import (
    LoginServiceConfig,
    PolicyMissing,
    chrome_policy_installed,
    run_login_browser,
    serve_login_app,
)


def test_chrome_policy_installed_false_for_empty_dir(tmp_path: Path) -> None:
    assert chrome_policy_installed(dirs=(tmp_path,)) is False


def test_run_login_browser_raises_policy_missing(tmp_path: Path) -> None:
    called = False

    async def fake_sign_in(**_kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"cookies": []}

    config = LoginServiceConfig(
        service_name="example",
        env_prefix="EXAMPLE",
        sign_in_fn=fake_sign_in,
        policy_dirs=(tmp_path,),
    )
    fake_window = SimpleNamespace(
        temp_profile=lambda prefix: tmp_path / prefix,
        layout=None,
        env=lambda: {},
        waiting=lambda: None,
        saving=lambda: None,
    )
    with pytest.raises(PolicyMissing):
        asyncio.run(run_login_browser(fake_window, config))
    assert called is False


def test_run_login_browser_invokes_sign_in_when_policy_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    async def fake_sign_in(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"cookies": [{"name": "sid", "value": "123", "domain": "example.com"}]}

    monkeypatch.setattr("mcp_account_kit.login.chrome_policy_installed", lambda _dirs: True)
    config = LoginServiceConfig(
        service_name="example",
        env_prefix="EXAMPLE",
        sign_in_fn=fake_sign_in,
        policy_dirs=(tmp_path,),
    )
    fake_window = SimpleNamespace(
        temp_profile=lambda prefix: tmp_path / f"{prefix}1",
        layout="1280x800",
        env=lambda: {"DISPLAY": ":99"},
        waiting=lambda: None,
        saving=lambda: None,
    )
    result = asyncio.run(run_login_browser(fake_window, config))
    assert result["cookies"][0]["name"] == "sid"
    assert seen["channel"] == "chrome"
    assert seen["locked"] is True


def test_serve_login_app_refuses_short_token() -> None:
    messages: list[str] = []

    async def fake_sign_in(**_kwargs: Any) -> dict[str, Any]:
        return {}

    config = LoginServiceConfig(
        service_name="example",
        env_prefix="EXAMPLE",
        sign_in_fn=fake_sign_in,
    )
    with pytest.raises(SystemExit) as exc_info:
        serve_login_app(config, env={"EXAMPLE_LOGIN_TOKEN": "too-short"}, diagnostic_fn=messages.append)
    assert exc_info.value.code == 1
    assert any("EXAMPLE_LOGIN_TOKEN" in m for m in messages)


def test_serve_login_app_passes_direct_view_false(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, Any] = {}
    (tmp_path / "vnc.html").write_text("<html></html>", encoding="utf-8")

    def fake_build_app(windows: Any, **kwargs: Any) -> object:
        captured["windows"] = windows
        captured.update(kwargs)
        return object()

    def fake_uvicorn_run(app: Any, **kwargs: Any) -> None:
        captured["uvicorn_app"] = app
        captured["uvicorn_kwargs"] = kwargs

    import signin_window.service as sw_service
    import uvicorn

    monkeypatch.setattr(sw_service, "build_app", fake_build_app)
    monkeypatch.setattr(uvicorn, "run", fake_uvicorn_run)
    monkeypatch.setattr("mcp_account_kit.login.chrome_policy_installed", lambda _dirs: True)

    async def fake_sign_in(**_kwargs: Any) -> dict[str, Any]:
        return {}

    config = LoginServiceConfig(service_name="example", env_prefix="EXAMPLE", sign_in_fn=fake_sign_in)
    serve_login_app(
        config,
        env={
            "EXAMPLE_LOGIN_TOKEN": "t" * 32,
            "EXAMPLE_LOGIN_NOVNC": str(tmp_path),
        },
    )
    assert captured["direct_view"] is False
    assert captured["token"] == "t" * 32
    assert captured["novnc_dir"] == tmp_path


def test_serve_login_app_fails_closed_when_novnc_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    messages: list[str] = []
    monkeypatch.setattr("mcp_account_kit.login.chrome_policy_installed", lambda _dirs: True)

    async def fake_sign_in(**_kwargs: Any) -> dict[str, Any]:
        return {}

    config = LoginServiceConfig(service_name="example", env_prefix="EXAMPLE", sign_in_fn=fake_sign_in)
    with pytest.raises(SystemExit) as exc_info:
        serve_login_app(
            config,
            env={
                "EXAMPLE_LOGIN_TOKEN": "t" * 32,
                "EXAMPLE_LOGIN_NOVNC": str(tmp_path),
            },
            diagnostic_fn=messages.append,
        )
    assert exc_info.value.code == 1
    assert any("vnc.html" in m and str(tmp_path) in m for m in messages)


def test_serve_login_app_resolves_mcp_login_novnc_and_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    captured: dict[str, Any] = {}
    (tmp_path / "vnc.html").write_text("<html></html>", encoding="utf-8")

    def fake_build_app(windows: Any, **kwargs: Any) -> object:
        captured["windows"] = windows
        captured.update(kwargs)
        return object()

    def fake_uvicorn_run(app: Any, **kwargs: Any) -> None:
        captured["uvicorn_app"] = app
        captured["uvicorn_kwargs"] = kwargs

    import signin_window.service as sw_service
    import uvicorn

    monkeypatch.setattr(sw_service, "build_app", fake_build_app)
    monkeypatch.setattr(uvicorn, "run", fake_uvicorn_run)
    monkeypatch.setattr("mcp_account_kit.login.chrome_policy_installed", lambda _dirs: True)

    async def fake_sign_in(**_kwargs: Any) -> dict[str, Any]:
        return {}

    config = LoginServiceConfig(service_name="example", env_prefix="EXAMPLE", sign_in_fn=fake_sign_in)
    serve_login_app(
        config,
        env={
            "EXAMPLE_LOGIN_TOKEN": "t" * 32,
            "MCP_LOGIN_NOVNC": str(tmp_path),
        },
    )
    assert captured["novnc_dir"] == tmp_path
    assert captured["direct_view"] is False

    # Default fallback resolves to /opt/novnc when neither env var is set
    messages: list[str] = []
    monkeypatch.setattr(Path, "is_file", lambda _self: False)
    with pytest.raises(SystemExit) as exc_info:
        serve_login_app(
            config,
            env={"EXAMPLE_LOGIN_TOKEN": "t" * 32},
            diagnostic_fn=messages.append,
        )
    assert exc_info.value.code == 1
    assert any("/opt/novnc" in m for m in messages)


def test_dockerfile_login_base_hardening() -> None:
    dockerfile = Path(__file__).resolve().parents[1] / "Dockerfile.login-base"
    text = dockerfile.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]

    from_lines = [line for line in lines if line.startswith("FROM ")]
    assert len(from_lines) == 3
    for from_line in from_lines:
        image_ref = from_line.split()[1]
        assert "@sha256:" in image_ref, f"FROM line must be digest-pinned: {from_line}"

    assert "ENV MCP_LOGIN_NOVNC=/opt/novnc" in lines
    assert "python -m signin_window.browser install-policy" in text
    assert "USER 1000:1000" in lines
    assert 'ENTRYPOINT ["dumb-init", "--"]' in lines
