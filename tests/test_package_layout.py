"""Rules for the package guardrails/ that its code cannot show by itself."""

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "guardrails"


def imported_modules(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            yield node.module or ""


def test_nothing_in_the_package_imports_app():
    # Under "python app.py" that module is __main__: importing app starts a second app.
    files = list(PACKAGE.rglob("*.py"))
    assert files
    offenders = [str(path) for path in files if "app" in imported_modules(path)]
    assert offenders == []
