"""One-time import of runs that very old versions kept in application.log."""

import json
import logging
import os
import uuid
from datetime import datetime

from guardrails.config import basedir, instance_dir
from guardrails.extensions import db
from guardrails.guard_client import attack_vector_names
from guardrails.models import Log
from guardrails.textsafe import clean_log_text

# Written once the runs of a very old version have been read from application.log.
LOG_IMPORT_MARKER_PATH = os.path.join(instance_dir, ".logs_imported")


def _parse_legacy_log_line(line):
    """Log row for one "time<TAB>prompt<TAB>status<TAB>details" line, else None."""
    parts = line.strip().split("\t")
    if len(parts) < 3:
        return None
    time_text, prompt, status = parts[:3]
    details = parts[3] if len(parts) > 3 else ""
    try:
        timestamp = datetime.strptime(time_text, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            clock = datetime.strptime(time_text, "%H:%M:%S").time()
        except ValueError:
            return None
        timestamp = datetime.combine(datetime.now().date(), clock)

    result = None
    if status == "Success":
        try:
            result = json.loads(details)
        except ValueError:
            pass
    return Log(
        uuid=str(uuid.uuid4()),
        timestamp=timestamp,
        prompt=prompt,
        attack_vectors=attack_vector_names(result if isinstance(result, dict) else None),
        result_json=result,
        error=None if status == "Success" else details,
    )


def migrate_logs_from_file():
    """Import runs that very old versions wrote to application.log. Runs once.

    The file itself is only read: it is the application log, and the lines from
    before a restart are the ones needed to find out why it restarted.
    """
    if os.path.exists(LOG_IMPORT_MARKER_PATH):
        return
    log_file = os.path.join(
        basedir, os.getenv("LOGS_DIR") or "logs", os.getenv("LOG_FILENAME", "application.log")
    )
    try:
        if os.path.exists(log_file):
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                rows = [row for row in map(_parse_legacy_log_line, f) if row is not None]
            db.session.add_all(rows)
            db.session.commit()
            if rows:
                logging.info("Imported %d run(s) from an old application.log", len(rows))
        with open(LOG_IMPORT_MARKER_PATH, "w", encoding="utf-8") as f:
            f.write("done\n")
    except Exception as exc:
        db.session.rollback()
        logging.error("Could not import old runs from the log file: %s", clean_log_text(exc))
