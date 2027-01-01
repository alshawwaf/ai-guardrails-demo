"""Reading API requests, and JSON answers for the ones that cannot be served."""

import logging
from datetime import datetime
from functools import wraps

from flask import jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from guardrails.config import PROMPT_MAX_CHARS
from guardrails.extensions import db
from guardrails.textsafe import clean_log_text


class ApiError(Exception):
    """A request the caller has to correct. The message says how."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def answer_api_error(error):
    return jsonify({"error": error.message}), error.status


def json_body():
    """The request's JSON object body."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("A JSON object body is required")
    return data


def read_prompt(data):
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ApiError("Prompt is required")
    if len(prompt) > PROMPT_MAX_CHARS:
        raise ApiError("Prompt is too long (max %d characters)" % PROMPT_MAX_CHARS, 413)
    return prompt


def as_bool(value):
    """JSON booleans as-is; common string/number spellings accepted, others False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def positive_int_arg(name, default):
    raw = request.args.get(name, "").strip()
    if not raw:
        return default
    # The length cap keeps the number inside what SQLite can hold.
    if not raw.isascii() or not raw.isdigit() or len(raw) > 9 or int(raw) < 1:
        raise ApiError("%s must be a whole number, 1 or higher" % name)
    return int(raw)


def date_arg(name):
    raw = request.args.get(name, "").strip()
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        raise ApiError("%s must be a date like 2026-01-31" % name) from None


def log_query_errors(view):
    """500 for a database error, never an empty list."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except SQLAlchemyError as exc:
            db.session.rollback()
            logging.error("Could not read the logs: %s", clean_log_text(exc))
            return jsonify({"error": "The logs could not be read from the database"}), 500

    return wrapper
