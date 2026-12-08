"""Self-enforcing package hygiene tests replacing prose contributor rules."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "mcp_account_kit"
TESTS_ROOT = Path(__file__).resolve().parents[1] / "tests"
OPTIONAL_DEPS = frozenset(
    {"signin_window", "account_connections", "python_multipart", "starlette", "uvicorn", "patchright"}
)
PRIVATE_MARKERS = ("dickgiesser.net", "nas-hk", "op://")


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_py_typed_marker_present() -> None:
    assert (SRC_ROOT / "py.typed").is_file()


def test_optional_dependencies_are_imported_lazily() -> None:
    for py_file in sorted(SRC_ROOT.glob("*.py")):
        leaked = sorted(_top_level_imports(py_file) & OPTIONAL_DEPS)
        assert not leaked, f"{py_file.name} eagerly imports optional deps: {', '.join(leaked)}"


def test_no_private_fleet_markers_in_source_or_tests() -> None:
    for root in (SRC_ROOT, TESTS_ROOT):
        for py_file in sorted(root.rglob("*.py")):
            if py_file.name == "test_kit_hygiene.py":
                continue
            text = py_file.read_text(encoding="utf-8")
            for marker in PRIVATE_MARKERS:
                assert marker not in text, f"{py_file.name} contains private marker {marker!r}"
