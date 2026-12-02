# Changelog

All notable changes to `mcp-account-kit` are documented in this file.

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
