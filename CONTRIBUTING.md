# Contributing

## Development

```bash
make bootstrap
make check
```

All tests run offline against synthetic fixtures.

## Guidelines

- Keep `mcp_account_kit` provider-neutral; provider-specific APIs, parsers, and
  tool definitions belong in each provider package.
- Maintain full static typing (`mypy src` with `strict = true`) and keep
  `py.typed` intact.
- Keep optional `[web]` and `[login]` dependencies lazy so the base package
  only requires `cryptography` and `fastmcp`.
- Never commit real credentials, cookies, tokens, or personal data in tests or
  examples.
