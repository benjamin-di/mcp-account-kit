.PHONY: bootstrap check lock

TEST_ARGS ?=

bootstrap:
	uv sync --locked

check:
	uv sync --locked
	.venv/bin/ruff check src tests
	.venv/bin/ruff format --check src tests
	.venv/bin/mypy src
	uv export --frozen --no-dev --extra login-base --no-emit-project --no-header --quiet -o /tmp/mcp-account-kit-requirements-login-base.lock
	diff -u requirements-login-base.lock /tmp/mcp-account-kit-requirements-login-base.lock && rm -f /tmp/mcp-account-kit-requirements-login-base.lock
	.venv/bin/python -m pytest $(TEST_ARGS)
	git diff --check

lock:
	uv lock
	uv export --frozen --no-dev --extra login-base --no-emit-project --no-header --quiet -o requirements-login-base.lock
