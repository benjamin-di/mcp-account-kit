.PHONY: bootstrap check

TEST_ARGS ?=

bootstrap:
	uv sync --locked

check:
	uv sync --locked
	.venv/bin/ruff check src tests
	.venv/bin/ruff format --check src tests
	.venv/bin/mypy src
	.venv/bin/python -m pytest $(TEST_ARGS)
	git diff --check
