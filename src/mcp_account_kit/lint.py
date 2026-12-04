"""Static AST contract linter CLI for MCP server repositories (``python -m mcp_account_kit.lint``)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .testing import (
    assert_login_never_automates_input,
    assert_serving_never_imports,
    assert_single_network_module,
)


class _UsageErrorParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _UsageErrorParser(
        prog="mcp-kit-lint",
        description="Static AST boundary checks for MCP server packages.",
        epilog="Exit status:\n  0   All checks passed\n  1   One or more violations found\n  64  Usage error",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--package-dir",
        type=Path,
        help="Path to the serving MCP package directory (checks network boundary and forbidden imports).",
    )
    parser.add_argument(
        "--network-module",
        action="append",
        default=[],
        help="Relative path or filename inside --package-dir allowed to import network clients (default: site.py).",
    )
    parser.add_argument(
        "--forbid-import",
        action="append",
        default=[],
        help="Module name forbidden inside --package-dir (repeatable, e.g. patchright, my_login).",
    )
    parser.add_argument(
        "--allow-import-file",
        action="append",
        default=[],
        help="Relative path or filename inside --package-dir exempt from --forbid-import (repeatable).",
    )
    parser.add_argument(
        "--login-dir",
        type=Path,
        help="Path to the human-only login package directory (checks no browser input automation).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.package_dir is None and args.login_dir is None:
        parser.error("at least one of --package-dir or --login-dir is required")

    failures: list[str] = []
    if args.package_dir is not None:
        allowed = tuple(args.network_module) if args.network_module else ("site.py",)
        try:
            assert_single_network_module(args.package_dir, allowed_modules=allowed)
        except AssertionError as exc:
            failures.append(str(exc))
        if args.forbid_import:
            try:
                assert_serving_never_imports(
                    args.package_dir,
                    forbidden_modules=args.forbid_import,
                    allow_files=args.allow_import_file,
                )
            except AssertionError as exc:
                failures.append(str(exc))

    if args.login_dir is not None:
        try:
            assert_login_never_automates_input(args.login_dir)
        except AssertionError as exc:
            failures.append(str(exc))

    if failures:
        for msg in failures:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
