"""The security log: who signed in, and who changed or deleted what.

It is a file of its own (security.log in the log folder), so the traffic of a busy demo
does not push it out. Every line also goes to the application log. A line never holds a
password, a key or a prompt.
"""

import logging
import os
from logging.handlers import RotatingFileHandler

from flask import has_request_context, request

from guardrails.logging_setup import LOG_DATE_FORMAT, LOG_FORMAT, SingleLineLogFilter
from guardrails.textsafe import clean_log_text

FILE_NAME = "security.log"
# The calls of Gateway Mode that change a management server or the connection to it.
GATEWAY_PREFIX = "/gateway/api/"
GATEWAY_ACTIONS = frozenset(
    {"connect", "disconnect", "domain", "lakera", "apply", "rollback", "discard"})

_logger = logging.getLogger("guardrails.audit")


def configure_audit_log(logs_dir):
    """Append to security.log in ``logs_dir``. It rotates and is never emptied."""
    path = os.path.abspath(os.path.join(logs_dir, FILE_NAME))
    for handler in list(_logger.handlers):
        if handler.baseFilename == path:
            return
        _logger.removeHandler(handler)
        handler.close()
    handler = RotatingFileHandler(
        path, maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter(LOG_FORMAT, LOG_DATE_FORMAT))
    handler.addFilter(SingleLineLogFilter())
    _logger.addHandler(handler)
    _logger.setLevel(logging.INFO)


def audit(event, *details):
    """Write one line: the event, the client address, and details for people."""
    client = request.remote_addr if has_request_context() else None
    _logger.info("%s", "; ".join(
        [event, "from %s" % clean_log_text(client or "-", 64),
         *(clean_log_text(detail, 500) for detail in details)]))


def audit_gateway_call(response):
    """After a request: note the Gateway Mode calls that change something."""
    action = request.path[len(GATEWAY_PREFIX):]
    if (request.method == "POST" and request.path.startswith(GATEWAY_PREFIX)
            and action in GATEWAY_ACTIONS and response.status_code != 401):
        audit("Gateway Mode %s" % action, "answered HTTP %d" % response.status_code)
    return response
