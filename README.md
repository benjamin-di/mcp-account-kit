# mcp-account-kit

Provider-neutral runtime and contract-testing kit for MCP account servers built on FastMCP, `signin-window`, and `account-connections`.

## Install

```bash
pip install mcp-account-kit                # base: cryptography, fastmcp
pip install 'mcp-account-kit[web]'         # + signin-window[oidc], account-connections, starlette
pip install 'mcp-account-kit[login]'       # + signin-window, uvicorn
pip install 'mcp-account-kit[login-base]'  # + pinned patchright (mcp-login-base image)
```

## Contract Checks

Run static AST boundary checks via CLI:

```bash
mcp-kit-lint --package-dir src/my_mcp --network-module site.py --forbid-import my_login --login-dir src/my_login
```

Run surface, schema, annotation, instruction, and error-catalog assertions in pytest:

```python
from mcp_account_kit.r2 import R2ActionGuard
from mcp_account_kit.safety import check_allowed_url, lean_input_schema, strip_control_chars
from mcp_account_kit.testing import assert_mcp_server_contract
```

## Hosted Login Base Image

`Dockerfile.login-base` publishes `ghcr.io/benjamin-di/mcp-login-base` (`USER 1000:1000`, managed Chrome policy pre-installed). Downstream login services build from it with `FROM ghcr.io/benjamin-di/mcp-login-base:<version>@sha256:<digest>`.

## Development

```bash
make bootstrap && make check
```
