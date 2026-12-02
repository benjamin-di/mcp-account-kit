from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp.exceptions import ToolError

from mcp_account_kit.logs import JsonFormatter, SafeParser, ToolCallLog, diagnostic, person_tag, setup


def test_json_formatter_and_person_tag() -> None:
    tag = person_tag("alice@example.com")
    assert len(tag) == 12
    assert tag == person_tag("alice@example.com")
    assert tag != person_tag("bob@example.com")

    fmt = JsonFormatter(lambda: {"service": "example-mcp", "version": "0.1.0"})
    record = logging.LogRecord("example.tools", logging.INFO, "", 0, "hello %s", ("world",), None)
    parsed = json.loads(fmt.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["component"] == "example.tools"
    assert parsed["msg"] == "hello world"
    assert parsed["service"] == "example-mcp"
    assert "ts" in parsed


def test_diagnostic_and_safe_parser(capsys: pytest.CaptureFixture[str]) -> None:
    diagnostic("example.cli", "bad config", context_fn=lambda: {"service": "example-mcp"})
    line = capsys.readouterr().err.strip()
    parsed = json.loads(line)
    assert parsed["component"] == "example.cli"
    assert parsed["msg"] == "bad config"
    assert parsed["service"] == "example-mcp"

    parser = SafeParser(prog="example", component="example.cli")
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--unknown-secret-flag=supersecret"])
    assert exc_info.value.code == 2
    err_out = capsys.readouterr().err
    assert "supersecret" not in err_out
    assert "Invalid command arguments" in err_out


def test_setup_configures_quiet_loggers() -> None:
    setup(context_fn=lambda: {"service": "example-mcp"}, default_level="INFO")
    assert logging.getLogger("httpx").level == logging.WARNING


def test_tool_call_log_ok_error_and_crash(caplog: pytest.LogCaptureFixture) -> None:
    mw = ToolCallLog("test.tools")
    ctx = SimpleNamespace(message=SimpleNamespace(name="example_status"))

    async def run_all() -> None:
        async def ok_next(_c: Any) -> Any:
            return SimpleNamespace(is_error=False)

        async def soft_err_next(_c: Any) -> Any:
            return SimpleNamespace(is_error=True)

        async def tool_err_next(_c: Any) -> Any:
            raise ToolError("expected error")

        async def crash_next(_c: Any) -> Any:
            raise RuntimeError("boom")

        with caplog.at_level(logging.INFO, logger="test.tools"):
            res = await mw.on_call_tool(ctx, ok_next)
            assert res.is_error is False
            await mw.on_call_tool(ctx, soft_err_next)
            with pytest.raises(ToolError):
                await mw.on_call_tool(ctx, tool_err_next)
            with pytest.raises(RuntimeError):
                await mw.on_call_tool(ctx, crash_next)

    asyncio.run(run_all())
    messages = [r.getMessage() for r in caplog.records if r.name == "test.tools"]
    assert any("example_status ok" in m for m in messages)
    assert any("example_status error" in m for m in messages)
    assert any("example_status crashed" in m for m in messages)
