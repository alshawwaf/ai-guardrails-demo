"""The one-time import of runs that very old versions kept in application.log."""

import pytest

from guardrails.runs.legacy_import import migrate_logs_from_file

LEGACY_LINES = (
    '2023-10-27 10:00:00\tTest Prompt 1\tSuccess\t'
    '{"breakdown": [{"detected": true, "detector_type": "moderated_content/crime"}]}\n'
    "2023-10-27 10:05:00\tTest Prompt 2\tError\tSome error message\n"
    "2023-10-27 10:06:00\tAdmin signed in from 192.0.2.1\n"
)


@pytest.fixture
def legacy_log(app_module, no_runs, monkeypatch, tmp_path):
    """An application.log of an old install that was never imported."""
    monkeypatch.setenv("LOGS_DIR", str(tmp_path))
    monkeypatch.delenv("LOG_FILENAME", raising=False)
    monkeypatch.setattr("guardrails.runs.legacy_import.LOG_IMPORT_MARKER_PATH",
                        str(tmp_path / ".logs_imported"))
    path = tmp_path / "application.log"
    path.write_text(LEGACY_LINES, encoding="utf-8")
    return path


def import_logs(app_module):
    with app_module.app.app_context():
        migrate_logs_from_file()
        return app_module.Log.query.order_by(app_module.Log.timestamp).all()


def test_old_runs_are_imported(app_module, legacy_log):
    first, second = import_logs(app_module)
    assert first.prompt == "Test Prompt 1" and first.attack_vectors == ["crime"]
    assert second.prompt == "Test Prompt 2" and second.error == "Some error message"


def test_the_log_file_is_never_emptied_and_read_only_once(app_module, legacy_log):
    assert len(import_logs(app_module)) == 2
    assert legacy_log.read_text(encoding="utf-8") == LEGACY_LINES
    assert len(import_logs(app_module)) == 2  # the next start imports nothing twice


def test_a_failed_import_is_tried_again(app_module, legacy_log, monkeypatch):
    def broken_commit():
        raise RuntimeError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(app_module.db.session, "commit", broken_commit)
        assert import_logs(app_module) == []
    assert len(import_logs(app_module)) == 2
