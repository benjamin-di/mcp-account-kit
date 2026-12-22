"""Hosted sign-in service helpers built on ``signin-window`` (``Windows`` + ``build_app``).

Requires the ``[login]`` optional dependency group at runtime. Enforces that Google Chrome's managed lock-down
policy is installed before opening a throwaway browser window.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CHROME_POLICY_DIR = Path("/etc/opt/chrome/policies/managed")


class PolicyMissing(Exception):
    """Managed Chrome policy is not installed (``python -m signin_window.browser install-policy``)."""


def chrome_policy_installed(dirs: tuple[Path, ...] = (CHROME_POLICY_DIR,)) -> bool:
    """Return ``True`` when the managed Chrome policy directory carries the lock-down policy."""
    from signin_window.browser import policy_installed as _policy_installed

    return bool(_policy_installed(dirs=dirs))


@dataclass(frozen=True)
class LoginServiceConfig:
    """Configuration for a hosted ``signin-window`` login worker."""

    service_name: str
    env_prefix: str
    sign_in_fn: Callable[..., Awaitable[dict[str, Any]]]
    channel: str = "chrome"
    extra_args: tuple[str, ...] = ("--window-position=0,0", "--enable-unsafe-swiftshader")
    policy_dirs: tuple[Path, ...] = (CHROME_POLICY_DIR,)
    min_token_length: int = 32


async def run_login_browser(window: Any, config: LoginServiceConfig) -> dict[str, Any]:
    """Run ``config.sign_in_fn`` inside ``window`` after verifying managed Chrome policy is present."""
    log = logging.getLogger(f"{config.service_name}-login")
    if not chrome_policy_installed(config.policy_dirs):
        log.error("no sign-in window: the managed Google Chrome policy is not installed")
        raise PolicyMissing()
    return await config.sign_in_fn(
        profile=window.temp_profile(f"{config.service_name}-login-"),
        layout=window.layout,
        env=window.env(),
        channel=config.channel,
        extra_args=config.extra_args,
        on_page=window.waiting,
        on_saving=window.saving,
        locked=True,
    )


def serve_login_app(
    config: LoginServiceConfig,
    *,
    env: Mapping[str, str] | None = None,
    log_setup_fn: Callable[[], None] | None = None,
    diagnostic_fn: Callable[[str], None] | None = None,
) -> None:
    """Start the hosted ``signin-window`` service with ``direct_view=False`` behind uvicorn."""
    import uvicorn
    from signin_window.service import Windows, build_app

    if log_setup_fn is not None:
        log_setup_fn()

    log = logging.getLogger(f"{config.service_name}-login")
    source = os.environ if env is None else env
    prefix = config.env_prefix

    def _fail(message: str) -> None:
        if diagnostic_fn is not None:
            diagnostic_fn(message)
        else:
            log.error("%s", message)
        raise SystemExit(1)

    token = (source.get(f"{prefix}_LOGIN_TOKEN") or "").strip()
    if len(token) < config.min_token_length:
        _fail(f"{prefix}_LOGIN_TOKEN (at least {config.min_token_length} characters) is required")

    if not chrome_policy_installed(config.policy_dirs):
        log.error("the managed Chromium policy is not installed: sign-in windows stay closed")

    async def _run(window: Any) -> dict[str, Any]:
        return await run_login_browser(window, config)

    try:
        slots = int(source.get(f"{prefix}_LOGIN_SLOTS") or 2)
        minutes = int(source.get(f"{prefix}_LOGIN_MINUTES") or 15)
        port = int(source.get("PORT") or 8080)
        windows = Windows(
            _run,
            slots=slots,
            minutes=minutes,
            xvfb=source.get(f"{prefix}_LOGIN_XVFB") or "Xvfb",
            x11vnc=source.get(f"{prefix}_LOGIN_X11VNC") or "x11vnc",
            # The relay in the server follows every window; one nobody follows (a crash, a lost reply) frees its slot.
            abandon_after=120,
        )
        novnc = Path(source.get(f"{prefix}_LOGIN_NOVNC") or source.get("MCP_LOGIN_NOVNC") or "/opt/novnc")
        if not (novnc / "vnc.html").is_file():
            _fail(f"noVNC assets not found at {novnc} (missing vnc.html)")
        app = build_app(windows, token=token, novnc_dir=novnc, direct_view=False)
        uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning", log_config=None)  # noqa: S104
    except (ValueError, OSError, OverflowError) as error:
        _fail(
            f"Check {prefix}_LOGIN_SLOTS, {prefix}_LOGIN_MINUTES, PORT and browser service configuration "
            f"({type(error).__name__})"
        )
