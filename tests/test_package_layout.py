"""Rules for the package guardrails/ that its code cannot show by itself."""

import ast
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from guardrails.models import Log
from guardrails.runs.store import record_gateway_log
from guardrails.settings.store import get_setting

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


def test_settings_and_runs_work_in_a_background_thread(app, save_settings):
    # Gateway Mode jobs read settings and record runs outside any request.
    save_settings(DEMO_PROJECT_ID="project-from-settings")
    with ThreadPoolExecutor(max_workers=1) as pool:
        project = pool.submit(get_setting, "DEMO_PROJECT_ID").result()
        entry = pool.submit(record_gateway_log, {"prompt": "hello"}).result()
    assert project == "project-from-settings"
    with app.app_context():
        assert Log.query.filter_by(uuid=entry["id"]).count() == 1
