"""scripts/backup.py and scripts/restore.py: a backup brings everything back, or says why not."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import sys
import tarfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


@pytest.fixture
def tools(monkeypatch):
    """The two scripts as modules, without leaving "backup" and "restore" behind."""
    monkeypatch.syspath_prepend(str(SCRIPTS))
    for name in ("backup", "restore"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    import backup
    import restore

    yield backup, restore
    for name in ("backup", "restore"):
        sys.modules.pop(name, None)


@pytest.fixture
def home(tmp_path, monkeypatch):
    """An installation with two log entries, key files and a rollback point."""
    for name in ("DATABASE_URL", "DB_PATH", "SETTINGS_ENCRYPTION_KEY", "APP_VERSION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("INSTANCE_DIR", str(tmp_path / "instance"))
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("AIGUARD_HOME", str(tmp_path / "aiguard"))
    (tmp_path / "instance").mkdir()
    (tmp_path / "aiguard").mkdir()
    with contextlib.closing(sqlite3.connect(str(tmp_path / "instance" / "demo_logs.db"))) as db:
        db.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, prompt TEXT)")
        db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
        db.executemany("INSERT INTO logs (prompt) VALUES (?)", [("one",), ("two",)])
        db.commit()
    (tmp_path / "instance" / ".settings_key").write_text("old key")
    (tmp_path / "instance" / ".logs_imported").write_text("done")
    (tmp_path / "aiguard" / "state.json").write_text('{"rollbacks": ["old"]}')
    return tmp_path


def prompts(home):
    with contextlib.closing(sqlite3.connect(str(home / "instance" / "demo_logs.db"))) as db:
        return [row[0] for row in db.execute("SELECT prompt FROM logs ORDER BY id")]


def change_everything(home):
    with contextlib.closing(sqlite3.connect(str(home / "instance" / "demo_logs.db"))) as db:
        db.execute("DELETE FROM logs")
        db.execute("INSERT INTO logs (prompt) VALUES ('later')")
        db.commit()
    (home / "instance" / ".settings_key").write_text("new key")
    (home / "instance" / ".logs_imported").unlink()
    (home / "instance" / ".settings_format").write_text("marker from a newer version")
    (home / "aiguard" / "state.json").write_text('{"rollbacks": ["new"]}')


def test_a_backup_brings_back_the_database_the_keys_and_the_rollback_points(tools, home):
    backup, restore = tools
    assert backup.main([]) == 0
    archive = backup.archives(home / "backups")[0]
    change_everything(home)

    assert restore.main(["--yes", str(archive)]) == 0
    assert prompts(home) == ["one", "two"]
    assert (home / "instance" / ".settings_key").read_text() == "old key"
    assert json.loads((home / "aiguard" / "state.json").read_text()) == {"rollbacks": ["old"]}
    # The app does not read the old log file into the restored database again.
    assert (home / "instance" / ".logs_imported").exists()
    # Not in the backup: a marker from a newer version would make the app refuse the older rows.
    assert not (home / "instance" / ".settings_format").exists()

    aside = next((home / "backups").glob("before-restore-*"))
    assert (aside / ".settings_key").read_text() == "new key"
    assert (aside / ".settings_format").exists()
    with contextlib.closing(sqlite3.connect(str(aside / "demo_logs.db"))) as db:
        assert db.execute("SELECT prompt FROM logs").fetchall() == [("later",)]


def test_an_archive_without_the_import_marker_leaves_the_marker_alone(tools, home):
    """Older backups do not have it. Without it the app would import the old log file again."""
    backup, restore = tools
    marker = home / "instance" / ".logs_imported"
    marker.unlink()
    archive, _ = backup.create_backup()
    marker.write_text("done")
    assert restore.main(["--yes", str(archive)]) == 0
    assert marker.exists()


def test_a_backup_during_a_write_is_complete(tools, home):
    """Rows that are only in the write-ahead log are in the backup; an unfinished change is not."""
    backup, _ = tools
    with contextlib.closing(sqlite3.connect(str(home / "instance" / "demo_logs.db"))) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("INSERT INTO logs (prompt) VALUES ('three')")
        db.commit()
        db.execute("INSERT INTO logs (prompt) VALUES ('not committed')")
        _, manifest = backup.create_backup()
        db.rollback()
    assert manifest["rows"] == {"logs": 3, "settings": 0}


def test_restore_reads_standard_input(tools, home, monkeypatch):
    backup, restore = tools
    path, _ = backup.create_backup()
    change_everything(home)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(path.read_bytes())))
    assert restore.main(["--yes", "-"]) == 0
    assert prompts(home) == ["one", "two"]


def test_restore_works_over_a_damaged_database(tools, home):
    backup, restore = tools
    path, _ = backup.create_backup()
    (home / "instance" / "demo_logs.db").write_bytes(b"this is not a database any more" * 100)
    assert restore.main(["--yes", str(path)]) == 0
    assert prompts(home) == ["one", "two"]


def rewrite(path, change):
    """Write an archive again with changed members ({name: bytes})."""
    with tarfile.open(str(path)) as archive:
        members = {m.name: archive.extractfile(m).read() for m in archive.getmembers()}
    change(members)
    with tarfile.open(str(path), "w:gz") as archive:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


@pytest.mark.parametrize("damage, message", [
    (lambda path: path.write_bytes(path.read_bytes()[:200]), "cannot be read"),
    (lambda path: path.write_bytes(b"no archive"), "cannot be read"),
    (lambda path: rewrite(path, lambda m: m.pop("manifest.json")), "not a backup"),
    (lambda path: rewrite(path, lambda m: m.pop(".settings_key")), "incomplete"),
    (lambda path: rewrite(path, lambda m: m.update({".settings_key": b"other"})), "has changed"),
])
def test_a_bad_backup_changes_nothing(tools, home, capsys, damage, message):
    backup, restore = tools
    path, _ = backup.create_backup()
    damage(path)
    assert restore.main(["--yes", str(path)]) == 1
    error = capsys.readouterr().err
    assert message in error and "Nothing was changed" in error
    assert prompts(home) == ["one", "two"]
    assert not list((home / "backups").glob("before-restore-*"))


def test_a_failed_backup_is_reported_and_leaves_no_file(tools, home, capsys):
    backup, _ = tools
    (home / "instance" / "demo_logs.db").write_bytes(b"this is not a database any more" * 100)
    assert backup.main([]) == 1
    assert "Backup failed" in capsys.readouterr().err
    assert list((home / "backups").iterdir()) == []


def test_no_database_is_a_failure(tools, home, capsys):
    backup, _ = tools
    (home / "instance" / "demo_logs.db").unlink()
    assert backup.main([]) == 1
    assert "no database" in capsys.readouterr().err


def test_old_backups_are_removed_and_other_files_stay(tools, home):
    backup, _ = tools
    folder = home / "backups"
    folder.mkdir()
    for day in range(1, 21):
        (folder / ("guardrails-200001%02d-000000.tar.gz" % day)).write_bytes(b"")
    (folder / "demo_logs_backup_20000101_000000.db").write_bytes(b"")
    assert backup.main([]) == 0
    left = backup.archives(folder)
    assert len(left) == 14
    assert left[0].name == "guardrails-20000108-000000.tar.gz"
    assert (folder / "demo_logs_backup_20000101_000000.db").exists()


def test_a_restart_does_not_add_a_backup(tools, home, monkeypatch):
    backup, _ = tools
    backup.create_backup()

    class Stop(Exception):
        pass

    waits = []

    def sleep(seconds):
        waits.append(seconds)
        raise Stop

    monkeypatch.setattr(backup.time, "sleep", sleep)
    with pytest.raises(Stop):
        backup.main(["--every", "24h"])
    assert len(backup.archives(home / "backups")) == 1
    assert 86000 < waits[0] <= 86400


def test_check_reports_a_missing_or_old_backup(tools, home):
    backup, _ = tools
    assert backup.main(["--check", "48h"]) == 1
    path, _ = backup.create_backup()
    assert backup.main(["--check", "48h"]) == 0
    os.utime(str(path), (0, 0))
    assert backup.main(["--check", "48h"]) == 1


def test_a_key_from_the_settings_is_never_written_but_mentioned(tools, home, monkeypatch, capsys):
    backup, restore = tools
    monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", "fake-key-from-env")
    assert backup.main([]) == 0
    assert "keep your .env" in capsys.readouterr().out
    path = backup.archives(home / "backups")[0]
    _, files = backup.read_archive(path)
    assert not any(b"fake-key-from-env" in data for data in files.values())
    monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY")
    assert restore.main(["--yes", str(path)]) == 0
    assert "need the SETTINGS_ENCRYPTION_KEY" in capsys.readouterr().out


@pytest.mark.parametrize("url, expected", [
    ("sqlite:////srv/app/x.db", "/srv/app/x.db"),
    ("sqlite:///x.db", "INSTANCE/x.db"),
])
def test_the_database_address_is_read_like_the_app_does(tools, home, monkeypatch, url, expected):
    backup, _ = tools
    monkeypatch.setenv("DATABASE_URL", url)
    assert backup.database_path() == Path(expected.replace("INSTANCE", str(home / "instance"))).resolve()
    monkeypatch.setenv("DATABASE_URL", "postgresql://db.example.invalid/app")
    with pytest.raises(backup.BackupError):
        backup.database_path()


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_backups_are_private(tools, home):
    backup, restore = tools
    os.umask(0o022)
    path, _ = backup.create_backup()
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert restore.main(["--yes", str(path)]) == 0
    assert (home / "instance" / ".settings_key").stat().st_mode & 0o777 == 0o600
