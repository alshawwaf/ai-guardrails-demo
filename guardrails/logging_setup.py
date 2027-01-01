"""The application log file, and warnings that also reach the container log."""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler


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
    """Write the application log to a rotating file in logs_dir.

    This must run before anything calls logging.info() and friends: a module-level
    logging call on an unconfigured root logger installs a stderr handler, and
    basicConfig() below would then silently do nothing.
    """
    if not os.path.exists(logs_dir):
        os.makedirs(logs_dir)
    logging.basicConfig(
        handlers=[
            RotatingFileHandler(
                os.path.join(logs_dir, os.getenv("LOG_FILENAME", "application.log")),
                maxBytes=5 * 1024 * 1024,
                backupCount=5,
                encoding="utf-8",
                delay=True,
            )
        ],
        level=logging.INFO,
        format="%(asctime)s\t%(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, SingleLineLogFilter) for f in handler.filters):
            handler.addFilter(SingleLineLogFilter())


def startup_warning(message):
    """WARN once at startup, to application.log and stderr (container logs).

    Messages must never contain secret values.
    """
    logging.warning(message)
    try:
        sys.stderr.write("WARNING: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass
