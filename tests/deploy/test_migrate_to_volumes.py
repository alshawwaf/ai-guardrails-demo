"""scripts/migrate_to_volumes.sh moves an old installation's data without losing any of it."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = "scripts/migrate_to_volumes.sh"
PREFIX = "ai-guardrails-demo"
# The old app, as far as its database goes: it writes, then keeps the file open.
OLD_DATABASE = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA journal_mode=WAL")
db.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, prompt TEXT)")
db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
db.executemany("INSERT INTO logs (prompt) VALUES (?)", [("prompt %d" % n,) for n in range(25)])
db.execute("INSERT INTO settings VALUES ('DEMO_API_KEY', 'not-a-real-key')")
db.commit()
print("ready", flush=True)
if sys.stdin.read() == "crash":
    os._exit(1)
db.close()
"""


@pytest.fixture
def old_process(tmp_path):
    """The running old app, with a write still waiting in the database's log.

    It must be a process of its own, as in real life. On Linux, a process that opens and closes a
    file loses all its locks on it. If the test held the database and also read its bytes, the
    script would find no lock, take itself for the last user and fold the log into the database.
    """
    instance = tmp_path / "fake" / "app" / "instance"
    instance.mkdir(parents=True)
    with subprocess.Popen([sys.executable, "-c", OLD_DATABASE, str(instance / "demo_logs.db")],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        assert process.stdout.readline().strip() == "ready"
        yield process
        if process.poll() is None:
            process.communicate()


@pytest.fixture
def old_app(shell, tmp_path, old_process):
    """The /app folder of an old container that is running."""
    fake = tmp_path / "fake"
    app = fake / "app"
    for folder in ("logs/aiguard", "backups", "models_cache/hub", "data"):
        (app / folder).mkdir(parents=True)
    (app / "instance" / ".settings_key").write_text("fake settings key\n")
    (app / "instance" / ".flask_secret").write_text("fake session key\n")
    (app / "logs" / "aiguard" / "state.json").write_text("{}")
    (app / "models_cache" / "hub" / "model.bin").write_bytes(b"model")
    (app / "data" / "triggers.json").write_text("[]")
    (fake / "volumes").mkdir()
    shell.program("docker", 'exec "$PYTHON" "$FAKE_DOCKER" "$@"\n')
    shell.env.update(FAKE=str(fake), FAKE_DOCKER=str(Path(__file__).with_name("fake_docker.py")))
    return app


def volume(app, name):
    return app.parent / "volumes" / ("%s-%s" % (PREFIX, name))


def rows(path, table):
    with contextlib.closing(sqlite3.connect(str(path))) as db:
        return db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]


def contents(folder):
    """Every file but SQLite's "-shm", which is only a lock table and changes when someone reads."""
    return {p.relative_to(folder).as_posix(): p.read_bytes()
            for p in folder.rglob("*") if p.is_file() and not p.name.endswith("-shm")}


def test_everything_arrives_and_the_old_data_stays(shell, old_app):
    before = contents(old_app)
    assert before["instance/demo_logs.db-wal"]
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 0, result.stdout + result.stderr

    instance = volume(old_app, "instance")
    # 25 rows, although they were only in the write-ahead log of the old database.
    assert rows(instance / "demo_logs.db", "logs") == 25
    assert rows(instance / "demo_logs.db", "settings") == 1
    assert sorted(p.name for p in instance.iterdir()) == [".flask_secret", ".settings_key", "demo_logs.db"]
    assert (instance / ".settings_key").read_text() == "fake settings key\n"
    assert (volume(old_app, "logs") / "aiguard" / "state.json").read_text() == "{}"
    assert (volume(old_app, "models") / "hub" / "model.bin").read_bytes() == b"model"
    # A library that was edited on the host is not lost either.
    assert (volume(old_app, "backups") / "triggers-before-volumes.json").read_text() == "[]"
    assert "25 logs, 1 settings" in result.stdout
    assert "triggers.json was changed" in result.stdout
    assert contents(old_app) == before


def test_rows_that_a_crashed_app_left_in_the_log_arrive_too(shell, old_app, old_process):
    """Nobody has the database open then, so SQLite may fold the log into it. No row may be lost."""
    old_process.communicate("crash")
    assert contents(old_app)["instance/demo_logs.db-wal"]
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 0, result.stdout + result.stderr
    for database in (volume(old_app, "instance") / "demo_logs.db", old_app / "instance" / "demo_logs.db"):
        assert rows(database, "logs") == 25
        assert rows(database, "settings") == 1


def test_everything_is_handed_to_the_user_of_the_image(shell, old_app):
    """The container runs as user and group 10001 and could not read the files otherwise."""
    assert shell.run("bash", SCRIPT).returncode == 0
    given = [json.loads(line) for line in (old_app.parent / "owners.txt").read_text(encoding="utf-8").splitlines()]
    assert {(uid, gid) for _, uid, gid in given} == {(10001, 10001)}
    paths = {Path(path).as_posix() for path, _, _ in given}
    volumes = old_app.parent / "volumes"
    for name in ("instance", "logs", "backups", "models"):
        folder = volume(old_app, name)
        assert {name} | {"%s/%s" % (name, p.relative_to(folder).as_posix()) for p in folder.rglob("*")} <= paths
    assert len(list(volumes.iterdir())) == 4


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_keys_and_database_are_private(shell, old_app):
    assert shell.run("bash", SCRIPT).returncode == 0
    instance = volume(old_app, "instance")
    assert instance.stat().st_mode & 0o777 == 0o700
    for name in ("demo_logs.db", ".settings_key", ".flask_secret"):
        assert (instance / name).stat().st_mode & 0o777 == 0o600


def test_a_second_run_changes_nothing(shell, old_app):
    assert shell.run("bash", SCRIPT).returncode == 0
    copied = contents(volume(old_app, "instance"))
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 1
    assert "already holds data" in result.stderr
    assert contents(volume(old_app, "instance")) == copied


def test_a_failed_copy_leaves_no_volumes_behind(shell, old_app):
    result = shell.run("bash", SCRIPT, FAKE_IMPORT_FAILS="1")
    assert result.returncode != 0
    assert "removed again" in result.stderr
    assert list((old_app.parent / "volumes").iterdir()) == []


def test_a_dry_run_creates_nothing(shell, old_app):
    result = shell.run("bash", SCRIPT, "--dry-run")
    assert result.returncode == 0, result.stderr
    assert list((old_app.parent / "volumes").iterdir()) == []


@pytest.mark.parametrize("value, noted", [("redis://redis:6379/0", True), ("memory://", False)])
def test_a_redis_setting_that_would_break_the_new_version_is_mentioned(shell, old_app, value, noted):
    (old_app / ".env").write_text("RATE_LIMIT_STORAGE=%s\n" % value)
    result = shell.run("bash", SCRIPT, "--dry-run", RATE_LIMIT_STORAGE="redis://redis:6379/0")
    assert result.returncode == 0, result.stderr
    assert ("RATE_LIMIT_STORAGE to Redis" in result.stdout) is noted


def test_models_can_be_left_out(shell, old_app):
    assert shell.run("bash", SCRIPT, "--skip-models").returncode == 0
    assert list(volume(old_app, "models").iterdir()) == []


@pytest.mark.parametrize("env, message", [
    ({"FAKE_CONTAINERS": ""}, "No running web container"),
    ({"FAKE_CONTAINERS": "one\ntwo"}, "More than one"),
    ({"FAKE_MOUNT": "volume"}, "nothing to move"),
])
def test_it_stops_when_the_container_is_not_clear(shell, old_app, env, message):
    result = shell.run("bash", SCRIPT, **env)
    assert result.returncode == 1
    assert message in result.stderr


def test_it_stops_when_the_folder_was_already_replaced(shell, old_app):
    if sys.platform == "win32":
        pytest.skip("Windows cannot delete the open database")
    (old_app / "instance" / "demo_logs.db").unlink()
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 1
    assert "There is no database" in result.stderr
    assert list((old_app.parent / "volumes").iterdir()) == []


def test_a_relative_database_path_starts_at_the_instance_folder(shell, old_app):
    """The old app read it so. The new one does not, so the line has to go."""
    (old_app / ".env").write_text("DB_PATH=demo_logs.db\n")
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 0, result.stderr
    assert "DB_PATH is set to demo_logs.db" in result.stdout and "Remove that line" in result.stdout
    assert rows(volume(old_app, "instance") / "demo_logs.db", "logs") == 25


def test_a_database_in_a_folder_below_the_instance_folder_is_not_taken_for_the_usual_one(shell, old_app):
    (old_app / ".env").write_text("DB_PATH=instance/demo_logs.db\n")
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 1
    assert "Copy it by hand" in result.stderr
    assert list((old_app.parent / "volumes").iterdir()) == []


def test_it_stops_when_the_data_is_in_another_place(shell, old_app):
    (old_app / ".env").write_text("DATABASE_URL=sqlite:////srv/elsewhere.db\n")
    result = shell.run("bash", SCRIPT)
    assert result.returncode == 1
    assert "DATABASE_URL is set" in result.stderr
