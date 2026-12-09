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

## Credential Connections

For providers with no web sign-in (native-app-only accounts), `CredentialConnections` serves the same
OIDC-guarded, personal-only Connections page as `PersonalConnections`, but the owner uploads a file or pastes a
credential instead of opening a sign-in window. Requires the `[web]` extra; `login_url`/`login_token` may be empty.

```python
from mcp_account_kit.connections import CredentialConnections, CredentialForm, CredentialResult
from mcp_account_kit.credentials import CredentialStore

form = CredentialForm(title="Upload your credential", instructions=("Export it from the app.",), max_bytes=65536)
app = CredentialConnections(backend, config, form).build_app()
```

The backend implements `CredentialConnectionsBackend`; `publish_credential(person_id, *, material,
expected_attempt)` checks the material with the provider and returns `CredentialResult(ok, message)`. The message
is shown escaped and must never contain the credential. Submits need a verified identity, the page's `Origin`
and a sign-in confirmed within five minutes; a `multipart/form-data` body with exactly one of file or text; at
most `max_bytes` (default 1 MiB) of strict UTF-8. The body is parsed in memory and never spooled to disk.
Set `CredentialForm.decode_file` to turn an uploaded file's raw bytes into the credential text yourself (for
example to pick one member out of an app's ZIP export, bounding what you decompress); raise
`CredentialFileError("person-safe message")` to refuse the file. The decoder runs in a worker thread and must
bound its own work; a blank result or one over `max_bytes` is refused. Pasted text is always strict UTF-8.

`CredentialStore(path, key=..., aad_prefix=f"my-mcp:credential:{person_id}")` stores the credential sealed with
AES-256-GCM (`key` is 32 bytes; `None` writes plaintext for local single-user use). Include the person id in
`aad_prefix` so a file moved to another person's path fails to open.

## Hosted Login Base Image

`Dockerfile.login-base` publishes `ghcr.io/benjamin-di/mcp-login-base` (`USER 1000:1000`, managed Chrome policy pre-installed). Downstream login services build from it with `FROM ghcr.io/benjamin-di/mcp-login-base:<version>@sha256:<digest>`.

## Development

```bash
make bootstrap && make check
```
