"""Care for the SQLite file: its folder, its mode, no deleted keys left in it, and a search
that knows every alphabet."""

import logging
import os

from sqlalchemy import event
from sqlalchemy.engine import make_url

from guardrails.config import database_uri, db_path, env_text, instance_dir
from guardrails.extensions import db
from guardrails.textsafe import clean_log_text


def report_old_database_place(uri):
    """Older versions read a relative DB_PATH from the instance folder. Without this message
    an update would look as if all runs and settings were lost."""
    old = os.path.join(instance_dir, env_text("DB_PATH"))
    if uri == database_uri and os.path.isfile(old) and not os.path.exists(db_path):
        logging.warning("DB_PATH now means %s. The database of the older version is %s. To keep "
                        "its runs and settings, stop the app and move that file.",
                        clean_log_text(db_path), clean_log_text(old))


def ensure_sqlite_parent_dir(uri):
    """Flask-SQLAlchemy only creates the folder for relative SQLite paths."""
    url = make_url(uri)
    # Not for ":memory:" or an empty name, which are not absolute either.
    if url.get_backend_name() != "sqlite" or not os.path.isabs(url.database or ""):
        return
    folder = os.path.dirname(url.database)
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError as exc:
        # The start fails a moment later, with an error that does not name the folder.
        logging.error("The folder of the database, %s, cannot be created: %s",
                      clean_log_text(folder), clean_log_text(exc))


def _sqlite_engine():
    engine = db.engine
    return engine if engine.dialect.name == "sqlite" else None


def _sqlite_secure_delete_on_connect(dbapi_connection, _record):
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA secure_delete=ON")  # constant statement, no input
    finally:
        cursor.close()


def enable_sqlite_secure_delete():
    """PRAGMA secure_delete=ON on every SQLite connection of the app.

    SQLite then overwrites deleted and replaced content with zeros instead of
    leaving it in the file's free pages, so an updated or cleared API key does
    not linger in instance/demo_logs.db or the backups copied from it.
    """
    engine = _sqlite_engine()
    if engine is None or event.contains(engine, "connect", _sqlite_secure_delete_on_connect):
        return False
    event.listen(engine, "connect", _sqlite_secure_delete_on_connect)
    engine.dispose()  # connections opened before the listener get it on reconnect
    return True


def _sqlite_lower_on_connect(dbapi_connection, _record):
    dbapi_connection.create_function(
        "lower", 1, lambda text: text.lower() if isinstance(text, str) else text, deterministic=True)


def enable_unicode_search():
    """Let lower() of SQLite know more than a to z, so a search ignores the case of every letter."""
    engine = _sqlite_engine()
    if engine is None or event.contains(engine, "connect", _sqlite_lower_on_connect):
        return
    event.listen(engine, "connect", _sqlite_lower_on_connect)
    engine.dispose()  # as above


def scrub_sqlite_free_space():
    """VACUUM the SQLite file (and truncate a WAL) so overwritten values are gone.

    Returns True when it ran. Never raises: the data is already re-encrypted,
    this only removes the old bytes.
    """
    try:
        engine = _sqlite_engine()
        if engine is None:
            return False
        db.session.remove()
        with engine.execution_options(isolation_level="AUTOCOMMIT").connect() as conn:
            conn.exec_driver_sql("PRAGMA secure_delete=ON")
            conn.exec_driver_sql("VACUUM")
            mode = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
            if str(mode or "").lower() == "wal":
                conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
        return True
    except Exception as e:
        logging.warning(
            "Could not compact the database after re-encrypting saved settings "
            "(old values may remain in its free space): %s",
            clean_log_text(e, 200),
        )
        return False


def restrict_sqlite_file_mode():
    """Best effort: make the SQLite database file owner-only (POSIX)."""
    if os.name != "posix":
        return
    try:
        engine = _sqlite_engine()
        path = engine.url.database if engine is not None else None
        if path and os.path.isfile(path) and os.stat(path).st_mode & 0o077:
            os.chmod(path, 0o600)
    except Exception:
        pass
