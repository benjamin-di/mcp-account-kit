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
