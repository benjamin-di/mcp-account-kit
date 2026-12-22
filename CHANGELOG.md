# Changelog

All notable changes to `mcp-account-kit` are documented in this file.

## 0.4.2

- `BrowserRoutes` runs the sign-in relay for the life of the server and closes
  open sign-in windows before shutdown completes. Before, only an open sign-in
  page noticed that a sign-in had finished: someone who signed in and closed
  the page, or whose phone went to sleep, lost it. Pass ASGI `lifespan` events
  through `BrowserRoutes`, as `uvicorn` does when it wraps the whole
  application.
- `serve_login_app` cancels a sign-in window that no relay has asked for in two
  minutes, so a server that crashed during a sign-in no longer blocks the next
  one. Upgrade the server together with, or before, its login service.
- Move to signin-window 1.x.

## 0.4.1

- Mark page entry as automatic so a deliberate local sign-out persists with signin-window 0.21. Permit library versions through 0.21.

## 0.4.0

- `connections`: `CredentialForm.decode_file` lets a provider turn an uploaded
  file's raw bytes into the credential text (for example one member of a ZIP
  export); raise `CredentialFileError` with a person-safe message to refuse
  it. The decoder runs in a worker thread; a blank result or one over
  `max_bytes` is refused. Pasted text is unchanged (strict UTF-8).

## 0.3.0

- `credentials`: `CredentialStore` keeps one provider credential (API token or
  exported credential file) per file, AES-256-GCM sealed with the format magic
  and a caller-supplied per-person AAD (plaintext only without a key, for local
  stdio use), written atomically with mode `0600`, symlinks refused (`clear()`
  removes a symlink, never its target), capped at 64 KiB; OS failures surface
  as `CredentialError`; `StoredCredential` hides the secret from `repr`.
- `connections`: `CredentialConnections` personal-only Connections page for
  providers without a web sign-in. The OIDC owner uploads or pastes a
  credential; the `CredentialConnectionsBackend` validates and stores it and
  returns a `CredentialResult`. Submissions require identity, same `Origin`,
  and a recent sign-in. Only `multipart/form-data` is accepted; the body is
  bounded by `CredentialForm.max_bytes` (default 1 MiB) while streaming and
  parsed entirely in memory, so credential bytes never reach a temporary file;
  values are decoded as strict UTF-8. No login service
  (`login_url`/`login_token`) is needed. The material is never logged or
  echoed. The `[web]` extra now declares `python-multipart`.
- `PersonalConnections` is unchanged for callers; its identity, refusal and
  disconnect handling now live in a shared private base class.
- `BrowserRoutes` accepts either Connections flow.

## 0.2.0

- `safety`: `strip_control_chars` (ANSI CSI/OSC + C0/C1 control stripping),
  `check_allowed_url` (scheme/host/path allowlists + private/loopback/link-local/ULA
  IP refusal), and `lean_input_schema`.
- `r2`: file-locked `R2ActionGuard` for irreversible actions (off-by-default
  daily caps, immediate `frozen` stop, person+args bound single-use tokens with
  TTL, pre-submit intent persistence, `outcome_unknown` on failed submit, and
  idempotent replay).
- `testing`: `assert_mcp_server_contract`, `assert_tool_names_valid`,
  `assert_no_person_selector_args`, `assert_tool_surface_budget`,
  `canonical_tool_surface`, `assert_untrusted_content_instructions`,
  `prepare`/`commit` annotation checks, and static AST boundary assertions
  (`assert_single_network_module`, `assert_serving_never_imports`,
  `assert_login_never_automates_input`).
- `lint`: `mcp-kit-lint` CLI (`python -m mcp_account_kit.lint`) for static AST
  boundary enforcement in CI.

## 0.1.0

- Initial release extracting the shared, provider-neutral runtime kit for
  cookie-handover MCP account servers:
  - `auth`: bearer token parsing, length enforcement, and FastMCP
    `StaticTokenVerifier` construction.
  - `fsio`: crash-safe `0600` atomic file writes, `O_NOFOLLOW` private reads,
    cross-process file locks, and stat keys.
  - `errors`: closed public error catalog (`ErrorCatalog`, `PublicErrorAction`,
    `ServiceError`) that never leaks `log_detail` or raw exceptions.
  - `state`: persistent UTC daily request budgets, pushback pause breaker with
    `Retry-After`, and unresolved error tracking.
  - `session`: AES-256-GCM sealed per-person cookie storage with AAD binding,
    domain filtering, monotonic generations, and disconnect barriers.
  - `build_identity`: embedded `build_identity.json` loader, fork-safe log
    context, and embedding CLI helper.
  - `logs`: stderr JSONL formatter, `person_tag`, `SafeParser`, and FastMCP
    `ToolCallLog` middleware.
  - `connections` (`[web]`): personal-only OIDC Connections UI and
    `BrowserRoutes` ASGI middleware with `Host` validation.
  - `login` (`[login]`): managed Chrome policy check and hosted `signin-window`
    app runner.
  - `testing`: reusable pytest assertions for error catalogs, root schema
    combinators, and MCP tool annotations.
