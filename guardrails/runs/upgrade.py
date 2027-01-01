"""Brings a logs table of an older version up to date, at every start.

Everything is optional for the older version too, so it still works with the table.
"""

import logging

from sqlalchemy import inspect

from guardrails.extensions import db
from guardrails.models import ADDED_LOG_COLUMNS, Log
from guardrails.scanners.result import detections_of
from guardrails.textsafe import clean_log_text
from guardrails.verdicts import kind_of_saved, old_model_error, verdict_of_saved

ROWS_AT_A_TIME = 200


def upgrade_logs_table():
    """Add the newer columns and indexes: create_all() never changes an existing table."""
    present = {column["name"] for column in inspect(db.engine).get_columns(Log.__tablename__)}
    missing = [name for name in ADDED_LOG_COLUMNS if name not in present]
    with db.engine.begin() as connection:
        for name in missing:
            kind = Log.__table__.columns[name].type.compile(db.engine.dialect)
            # Constant names and types from the model, no input.
            connection.exec_driver_sql("ALTER TABLE logs ADD COLUMN %s %s" % (name, kind))
    for index in Log.__table__.indexes:
        index.create(db.engine, checkfirst=True)
    if missing:
        logging.info("Added columns to the logs table: %s", ", ".join(missing))


def upgrade_log_rows():
    """Give rows of older versions the kind and the verdict that the pages count."""
    done = 0
    try:
        while True:
            rows = Log.query.filter(Log.kind.is_(None)).limit(ROWS_AT_A_TIME).all()
            if not rows:
                break
            for row in rows:
                _fill(row)
            db.session.commit()
            done += len(rows)
    except Exception as exc:
        # The app is still useful without the numbers of old runs.
        db.session.rollback()
        logging.error("Could not upgrade old runs: %s", clean_log_text(exc, 300))
    if done:
        logging.info("Worked out the verdict of %d older run(s)", done)


def _fill(row):
    row.kind = kind_of_saved(row.result_json)
    try:
        row.verdict = verdict_of_saved(row.result_json, row.request_json, row.error)
    except (AttributeError, TypeError):
        # No verdict is shown as unknown. One such row must not stop all the others.
        logging.warning("Run %s has an unknown format; it gets no verdict", clean_log_text(row.uuid, 40))
    model_error = row.kind == "playground" and old_model_error(row.result_json)
    if model_error:
        # Shown as an error from now on. It was saved in the place of the reply.
        row.result_json = {**row.result_json, "openai_response": None, "llm_error": {
            "provider": None, "code": "call_failed", "message": model_error}}
        row.error = row.error or model_error
    if row.kind == "benchmark":
        # Older versions stored passed checks and error texts as attack vectors too.
        try:
            names = [name for r in row.result_json["results"] for name in detections_of(r)]
            row.attack_vectors = list(dict.fromkeys(names))
        except (AttributeError, TypeError):
            logging.warning("Benchmark run %s has an unknown format; kept as it is",
                            clean_log_text(row.uuid, 40))
