"""The application log: a file that outlives restarts, and standard output for containers."""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

LOG_FORMAT = "%(asctime)s\t%(levelname)s %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


class SingleLineLogFilter(logging.Filter):
    """Keep every message on one tab-free line.

    Logged text (user input, provider errors) can then never forge a log line,
    or look like a stored run to migrate_logs_from_file().
    """

    def filter(self, record):
        try:
            message = record.getMessage()
        except Exception:
            return True
        if "\t" in message or "\n" in message or "\r" in message:
            record.msg = message.replace("\t", " ").replace("\r", " ").replace("\n", " ")
            record.args = None
        return True


def configure_logging(logs_dir):
    """Write the application log to a rotating file in logs_dir, and to standard output.

    This must run before anything calls logging.info() and friends: a module-level
    logging call on an unconfigured root logger installs a stderr handler, and
    basicConfig() below would then silently do nothing.
    """
    os.makedirs(logs_dir, exist_ok=True)
    log_file = RotatingFileHandler(
        os.path.join(logs_dir, os.getenv("LOG_FILENAME", "application.log")),
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
        delay=True,
    )
    logging.basicConfig(
        handlers=[log_file, _standard_output()],
        level=logging.INFO,
        format=LOG_FORMAT,
        datefmt=LOG_DATE_FORMAT,
    )
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, SingleLineLogFilter) for f in handler.filters):
            handler.addFilter(SingleLineLogFilter())


def _standard_output():
    # A Windows console may not know every character of a message.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    return logging.StreamHandler(sys.stdout)
