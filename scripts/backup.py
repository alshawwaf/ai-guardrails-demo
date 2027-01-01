#!/usr/bin/env python3
"""Back up everything this installation cannot recreate into one file.

    python scripts/backup.py                 one backup now
    python scripts/backup.py --every 24h     keep running, one backup a day
    python scripts/backup.py --check 48h     fail when the newest backup is older

The archive guardrails-YYYYmmdd-HHMMSS.tar.gz (time in UTC) holds the database
(logs and saved settings), the key files that decrypt the saved API keys, and the
rollback points of Gateway Mode. Anyone who has the file has those keys: store it
like a password. Models and run logs are not included. restore.py puts it back.

Exit code 0 when the backup was written and checked, 1 when not.
Standard library only, so it also runs without the app's packages.
"""

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sqlite3
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
FORMAT = 1
MANIFEST = "manifest.json"
DATABASE = "demo_logs.db"
KEY_FILES = (".settings_key", ".flask_secret", ".settings_format")
# Says that the log file of a very old version was read into the database. Without it, a
# restore would read that file again and store its runs twice.
IMPORT_MARKER = ".logs_imported"
GATEWAY_STATE = "gateway/state.json"
ARCHIVE_NAME = re.compile(r"^guardrails-\d{8}-\d{6}\.tar\.gz$")
COUNTED_TABLES = ("logs", "settings")
RETRY_SECONDS = 300


class BackupError(Exception):
    """The backup or restore cannot go on. The message is for the person running it."""


# ---------------------------------------------------------------------------
# Where the app keeps its state
# ---------------------------------------------------------------------------


def load_env_file():
    """Read .env like the app does. In the container the values are already set."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(ROOT / ".env")


def _setting(name):
    return os.environ.get(name, "").strip()


def _path_setting(name, default):
    """A relative value is next to app.py, as in the app, wherever this script is started."""
    return (ROOT / (_setting(name) or default)).resolve()


def instance_dir():
    return _path_setting("INSTANCE_DIR", "instance")


def backup_dir():
    return _path_setting("BACKUP_DIR", "backups")


def database_path():
    """The SQLite file the app uses (DATABASE_URL, then DB_PATH, then the default)."""
    url = _setting("DATABASE_URL")
    if url:
        parts = urlsplit(url)
        # sqlite:///relative.db, sqlite:////absolute.db, sqlite:///C:/windows.db
        path = unquote(parts.path)[1:]
        if parts.scheme.split("+")[0] != "sqlite" or not path:
            raise BackupError("DATABASE_URL is not a SQLite file. Use your database's own backup tool.")
        return (instance_dir() / path).resolve()  # the app resolves relative names the same way
    return _path_setting("DB_PATH", instance_dir() / DATABASE)


def state_files():
    """Name in the archive -> file on disk, for everything that is backed up."""
    gateway_home = Path(_setting("AIGUARD_HOME") or ROOT / "logs" / "aiguard").expanduser()
    files = {DATABASE: database_path()}
    files.update({name: instance_dir() / name for name in (*KEY_FILES, IMPORT_MARKER)})
    files[GATEWAY_STATE] = gateway_home / "state.json"
    return files


# ---------------------------------------------------------------------------
# Creating and checking an archive
# ---------------------------------------------------------------------------


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def snapshot_database(source, target):
    """A consistent copy of the database, also while the app is writing to it."""
    if not source.is_file():
        raise BackupError("There is no database at %s yet. Start the app once, then try again." % source)
    with contextlib.closing(sqlite3.connect(str(source), timeout=30)) as live:
        with contextlib.closing(sqlite3.connect(str(target))) as copy:
            live.backup(copy)
            # The copy must be one complete file, without a separate write-ahead log.
            copy.execute("PRAGMA journal_mode=DELETE")


def check_database(path):
    """Rows per table of a sound database; BackupError when the file is damaged."""
    try:
        with contextlib.closing(sqlite3.connect(str(path))) as db:
            result = db.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise BackupError("The database is damaged: %s" % result)
            present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            return {
                table: db.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0]
                for table in COUNTED_TABLES
                if table in present
            }
    except sqlite3.DatabaseError as exc:
        raise BackupError("The database cannot be read: %s" % exc) from exc


def _add(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.mode = 0o600
    member.mtime = int(time.time())
    archive.addfile(member, io.BytesIO(data))


def read_archive(path):
    """(manifest, {name: bytes}) of a backup, every file checked against its checksum.

    Files are read by name and never unpacked, so an archive cannot write anywhere.
    """
    try:
        with tarfile.open(str(path), "r:gz") as archive:
            members = {m.name: m for m in archive.getmembers() if m.isfile()}
            if MANIFEST not in members:
                raise BackupError("%s is not a backup made by scripts/backup.py." % path)
            manifest = json.loads(archive.extractfile(members[MANIFEST]).read().decode("utf-8"))
            if manifest.get("format") != FORMAT:
                raise BackupError("This backup was made by another version (format %r)." % manifest.get("format"))
            files = {}
            for name, checksum in manifest["sha256"].items():
                if name not in members:
                    raise BackupError("The backup is incomplete: %s is missing." % name)
                files[name] = archive.extractfile(members[name]).read()
                if sha256(files[name]) != checksum:
                    raise BackupError("The backup is damaged: %s has changed." % name)
    except (tarfile.TarError, OSError, EOFError, ValueError, KeyError, AttributeError) as exc:
        raise BackupError("%s cannot be read as a backup: %s" % (path, exc)) from exc
    if DATABASE not in files:
        raise BackupError("The backup holds no database.")
    return manifest, files


def create_backup(folder=None):
    """Write and check one archive. Returns (path, manifest)."""
    folder = Path(folder) if folder else backup_dir()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    sources = state_files()
    with tempfile.TemporaryDirectory(prefix="guardrails-backup-") as scratch:
        snapshot = Path(scratch) / DATABASE
        snapshot_database(sources[DATABASE], snapshot)
        rows = check_database(snapshot)
        contents = {DATABASE: snapshot.read_bytes()}
    for name, source in sources.items():
        if name != DATABASE and source.is_file():
            contents[name] = source.read_bytes()

    created = time.gmtime()
    manifest = {
        "format": FORMAT,
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", created),
        "app_version": _setting("APP_VERSION") or "unknown",
        "settings_key": "environment" if _setting("SETTINGS_ENCRYPTION_KEY") else "file",
        "rows": rows,
        "sha256": {name: sha256(data) for name, data in contents.items()},
    }
    target = folder / time.strftime("guardrails-%Y%m%d-%H%M%S.tar.gz", created)
    unfinished = folder / (target.name + ".part")
    try:
        # Created with mode 0600, never wider, whatever the umask is.
        handle = os.open(str(unfinished), os.O_RDWR | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(handle, "w+b") as raw:
            with tarfile.open(fileobj=raw, mode="w:gz") as archive:
                _add(archive, MANIFEST, json.dumps(manifest, indent=2).encode("utf-8"))
                for name, data in contents.items():
                    _add(archive, name, data)
            raw.flush()
            os.fsync(raw.fileno())
        read_archive(unfinished)
        os.replace(str(unfinished), str(target))
    finally:
        with contextlib.suppress(OSError):
            unfinished.unlink()
    return target, manifest


def archives(folder):
    """The backups in a folder, oldest first (the name holds the time)."""
    if not Path(folder).is_dir():
        return []
    return sorted(p for p in Path(folder).iterdir() if ARCHIVE_NAME.match(p.name))


def remove_old(folder, keep):
    for old in archives(folder)[:-keep]:
        old.unlink()
        print("Removed the old backup %s" % old.name)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def run_once(keep):
    target, manifest = create_backup()
    rows = ", ".join("%d %s" % (count, table) for table, count in manifest["rows"].items())
    print("Backup written and checked: %s (%s)" % (target, rows or "empty database"))
    if manifest["settings_key"] == "environment":
        print("The saved API keys are encrypted with SETTINGS_ENCRYPTION_KEY from your settings. "
              "It is not in the backup: keep your .env as well.")
    remove_old(target.parent, keep)


def newest_age():
    """Seconds since the newest backup; None when there is none."""
    found = archives(backup_dir())
    return max(0.0, time.time() - found[-1].stat().st_mtime) if found else None


def run_forever(every, keep):
    """One backup per interval. A restart does not add one, so it cannot push out old ones."""
    while True:
        age = newest_age()
        if age is not None and age < every:
            time.sleep(every - age)
            continue
        try:
            run_once(keep)
        except (BackupError, OSError, sqlite3.Error) as exc:
            print("Backup failed: %s Next try in %d minutes." % (exc, RETRY_SECONDS // 60),
                  file=sys.stderr, flush=True)
            time.sleep(RETRY_SECONDS)


def duration(text):
    """'24h', '30m' or '90s' in seconds."""
    match = re.fullmatch(r"(\d+)([hms])", text.strip().lower())
    if not match or int(match.group(1)) == 0:
        raise argparse.ArgumentTypeError("use a number and h, m or s, for example 24h")
    return int(match.group(1)) * {"h": 3600, "m": 60, "s": 1}[match.group(2)]


def positive(text):
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("use a number of at least 1")
    return int(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Back up the database, the key files and Gateway Mode's state.")
    parser.add_argument("--keep", type=positive, default=14, help="how many backups to keep (default 14)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--every", type=duration, metavar="24h", help="keep running and back up at this interval")
    mode.add_argument("--check", type=duration, metavar="48h", help="only check that a backup this recent exists")
    args = parser.parse_args(argv)
    load_env_file()

    if args.check:
        age = newest_age()
        if age is None or age > args.check:
            print("There is no backup yet." if age is None else "The newest backup is %d hours old." % (age // 3600),
                  file=sys.stderr)
            return 1
        return 0
    if args.every:
        run_forever(args.every, args.keep)
    try:
        run_once(args.keep)
    except (BackupError, OSError, sqlite3.Error) as exc:
        print("Backup failed: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
