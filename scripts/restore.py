#!/usr/bin/env python3
"""Put a backup made by backup.py back in place.

    python scripts/restore.py guardrails-YYYYmmdd-HHMMSS.tar.gz
    python scripts/restore.py --yes - < guardrails-YYYYmmdd-HHMMSS.tar.gz

Stop the web service first. "make restore FILE=..." does all of it for the
Docker installation. The backup is checked before anything changes. The files that
are replaced are kept in a folder before-restore-... beside the backups.

Exit code 0 when everything was restored and checked, 1 when not.
"""

import argparse
import contextlib
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup  # noqa: E402

SQLITE_SIDE_FILES = ("-wal", "-shm", "-journal")


def set_aside(files):
    """Copy the current files, damaged or not, to a folder of their own. Returns it, or None."""
    present = [path for path in files if path.is_file()]
    if not present:
        return None
    parent = backup.backup_dir()
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=time.strftime("before-restore-%Y%m%d-%H%M%S-", time.gmtime()), dir=str(parent)))
    for path in present:
        shutil.copy2(str(path), str(folder / path.name))
        os.chmod(str(folder / path.name), 0o600)
    return folder


def write_private(path, data):
    """Replace a file in one step, readable by its owner only."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, name = tempfile.mkstemp(prefix=".restore-", dir=str(path.parent))
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if os.name == "posix" and os.geteuid() == 0:
            owner = path.parent.stat()
            os.chown(name, owner.st_uid, owner.st_gid)
        os.replace(name, str(path))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


def check_contents(files):
    """Rows per table of the database in the backup, before it is used."""
    with tempfile.TemporaryDirectory(prefix="guardrails-restore-") as scratch:
        candidate = Path(scratch) / backup.DATABASE
        candidate.write_bytes(files[backup.DATABASE])
        return backup.check_database(candidate)


def restore(archive):
    """Restore an archive. Returns (manifest, rows per table, folder with the previous files or None)."""
    try:
        manifest, files = backup.read_archive(archive)
        check_contents(files)
    except backup.BackupError as exc:
        raise backup.BackupError("%s Nothing was changed." % exc) from exc
    targets = backup.state_files()
    database = targets[backup.DATABASE]
    side_files = [database.with_name(database.name + suffix) for suffix in SQLITE_SIDE_FILES]

    previous = set_aside(list(targets.values()) + side_files)
    try:
        # An old write-ahead log would be applied to the restored database.
        for path in side_files:
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
        for name, target in targets.items():
            if name in files:
                write_private(target, files[name])
            elif name != backup.IMPORT_MARKER:  # not in older backups, and still true
                # A key or format marker from now does not belong to the older data.
                with contextlib.suppress(FileNotFoundError):
                    target.unlink()
        rows = backup.check_database(database)
    except (OSError, sqlite3.Error, backup.BackupError) as exc:
        kept = " The previous files are in %s." % previous if previous else ""
        raise backup.BackupError("The restore stopped half way: %s%s" % (exc, kept)) from exc
    if rows != manifest["rows"]:
        raise backup.BackupError("The restored database has %s rows, the backup had %s." % (rows, manifest["rows"]))
    return manifest, rows, previous


def key_warning(manifest):
    """What to say when the saved API keys may not be readable after the restore."""
    from_settings = bool(os.environ.get("SETTINGS_ENCRYPTION_KEY", "").strip())
    if manifest["settings_key"] == "environment" and not from_settings:
        return ("The saved API keys need the SETTINGS_ENCRYPTION_KEY that was set when this backup was made. "
                "Set it in .env, or enter the keys again on the Settings page.")
    if manifest["settings_key"] == "file" and from_settings:
        return ("SETTINGS_ENCRYPTION_KEY is set now but was not when this backup was made. Remove it from .env to "
                "use the key from the backup, or enter the API keys again on the Settings page.")
    return None


def confirmed():
    print("This replaces the current database, key files and Gateway Mode state.")
    print("The web service must be stopped. The current files are kept beside the backups.")
    try:
        return input("Type yes to go on: ").strip().lower() == "yes"
    except EOFError:
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description="Put a backup made by backup.py back in place.")
    parser.add_argument("file", help="the backup, or - to read it from standard input")
    parser.add_argument("--yes", action="store_true", help="do not ask")
    args = parser.parse_args(argv)
    if args.file == "-" and not args.yes:
        parser.error("reading from standard input needs --yes")
    backup.load_env_file()
    if not args.yes and not confirmed():
        print("Nothing was changed.")
        return 1

    with tempfile.TemporaryDirectory(prefix="guardrails-restore-") as scratch:
        archive = Path(args.file)
        if args.file == "-":
            archive = Path(scratch) / "backup.tar.gz"
            with open(str(archive), "wb") as out:
                shutil.copyfileobj(sys.stdin.buffer, out)
        try:
            manifest, rows, previous = restore(archive)
        except (backup.BackupError, OSError, sqlite3.Error) as exc:
            print("Restore failed: %s" % exc, file=sys.stderr)
            return 1
    counts = ", ".join("%d %s" % (count, table) for table, count in rows.items())
    print("Restored the backup from %s (%s)." % (manifest["created"], counts or "empty database"))
    if previous:
        print("The previous files are in %s" % previous)
    warning = key_warning(manifest)
    if warning:
        print("Note: %s" % warning)
    return 0


if __name__ == "__main__":
    sys.exit(main())
