# Security Policy

## Supported Versions

Only the latest release on `main` receives security fixes.

## Reporting a Vulnerability

Please report security issues privately through GitHub's private vulnerability
reporting on `benjamin-di/mcp-account-kit` rather than opening a public issue.

## Security Model

- `mcp_account_kit.session` seals sessions at rest with AES-256-GCM bound to
  `person_id` via AAD to prevent cross-person file swaps, and restricts stored
  cookies to explicit provider domain allowlists.
- `mcp_account_kit.fsio` writes private files atomically with `0600`
  permissions and refuses symlinks (`O_NOFOLLOW`) on reads.
- `mcp_account_kit.errors` enforces a closed error envelope so internal
  `log_detail` values and raw exceptions never reach MCP tool results.
- `mcp_account_kit.logs` emits JSONL to stderr without logging tool arguments,
  cookies, tokens, or provider response bodies.
- `mcp_account_kit.login` refuses to open remote sign-in windows when the
  managed Chromium lock-down policy is absent.
