"""Care for the SQLite file: its folder, its mode, and no deleted keys left in it."""

import logging
import os

from sqlalchemy import event, inspect
from sqlalchemy.engine import make_url

from guardrails.extensions import db
from guardrails.models import ADDED_LOG_COLUMNS, Log
from guardrails.textsafe import clean_log_text


def ensure_sqlite_parent_dir(uri):
    """Flask-SQLAlchemy only creates the folder for relative SQLite paths."""
    try:
        url = make_url(uri)
        if url.get_backend_name() == "sqlite" and url.database not in (None, "", ":memory:"):
            if os.path.isabs(url.database):
                os.makedirs(os.path.dirname(url.database), exist_ok=True)
    except Exception:
        pass


def add_missing_log_columns():
    """Add the newer columns to a logs table that an older version created.

    create_all() never changes an existing table. The columns are all optional, so the
    older version still works with the table.
    """
    present = {column["name"] for column in inspect(db.engine).get_columns(Log.__tablename__)}
    missing = [name for name in ADDED_LOG_COLUMNS if name not in present]
    if not missing:
        return []
    with db.engine.begin() as connection:
        for name in missing:
            kind = Log.__table__.columns[name].type.compile(db.engine.dialect)
            # Constant names and types from the model, no input.
            connection.exec_driver_sql("ALTER TABLE logs ADD COLUMN %s %s" % (name, kind))
    logging.info("Added columns to the logs table: %s", ", ".join(missing))
    return missing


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
        if path and path != ":memory:" and os.path.isfile(path):
            if os.stat(path).st_mode & 0o077:
                os.chmod(path, 0o600)
    except Exception:
        pass
