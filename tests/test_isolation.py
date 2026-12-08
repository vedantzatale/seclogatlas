"""
Ground-truth isolation, enforced statically: online packages must not import
evaluation-only code or the label store.
"""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "seclog_atlas"
ONLINE = ["contracts", "ingestion", "detection", "timeline", "api", "dashboard"]
FORBIDDEN = ("seclog_atlas.evaluation", "seclog_atlas.storage.label_store", "LabelStore")


def imported_names(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)
            yield from (alias.name for alias in node.names)


@pytest.mark.parametrize("package", ONLINE)
def test_online_package_never_imports_evaluation_code(package):
    for path in (PACKAGE / package).rglob("*.py"):
        if "tests" in path.parts:
            continue
        bad = [n for n in imported_names(path) if n.startswith(FORBIDDEN[0]) or n.startswith(FORBIDDEN[1])
               or n == FORBIDDEN[2]]
        assert not bad, f"{path.relative_to(PACKAGE)} imports evaluation-only code: {bad}"
