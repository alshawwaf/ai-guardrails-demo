"""Reading API requests, and the answers for requests that cannot be served."""

import json
import logging
import traceback
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import jsonify, render_template, request
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import InternalServerError

from guardrails.config import PROMPT_MAX_CHARS
from guardrails.extensions import db
from guardrails.security.gate import is_api_path
from guardrails.textsafe import NestedTooDeeply, clean_log_text, read_json


class ApiError(Exception):
    """A request the caller has to correct. The message says how."""

    def __init__(self, message, status=400, **extra):
        super().__init__(message)
        self.message = message
        self.status = status
        self.extra = extra  # more fields of the answer


def answer_api_error(error):
    """The JSON answer for a request that a route refused with ApiError."""
    return jsonify({"error": error.message, **error.extra}), error.status


def answer_http_error(error):
    """A page with the app's header for 404, 405, 413 and the like; JSON on API paths."""
    if request.endpoint == "static":
        return error
    response = error.get_response()  # keeps the status and headers such as Allow
    if is_api_path(request.path):
        response.set_data(json.dumps({"error": "%s (HTTP %s)" % (error.description, error.code)}))
        response.mimetype = "application/json"
        return response
    try:
        response.set_data(render_template("error.html", code=error.code))
    except Exception as exc:  # the header needs the database, which may be what failed
        logging.error("The error page could not be shown: %s", clean_log_text(exc))
        return error
    response.mimetype = "text/html"
    return response


def answer_unexpected_error(error):
    """A bug. The log gets the details, the browser a number to find them with."""
    error_id = uuid.uuid4().hex[:8]
    logging.error("Unexpected error %s: %s", error_id,
                  clean_log_text("".join(traceback.format_exception(error))[-4000:], 4000))
    return answer_http_error(InternalServerError(
        "Something went wrong on the server. The application log has the details under %s"
        % error_id))


def json_body():
    """The request's JSON object body."""
    try:
        data = read_json(request.get_data()) if request.is_json else None
    except NestedTooDeeply as exc:
        raise ApiError(str(exc)) from None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise ApiError("A JSON object body is required")
    return data


def read_prompt(data):
    """The prompt of a request body. A 400 without one, a 413 when it is too long."""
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


def choice(data, name, options):
    """One of the ``options``; the first one when the field is missing."""
    value = data.get(name) or options[0]
    if value not in options:
        raise ApiError("%s must be one of: %s" % (name, ", ".join(options)))
    return value


def choice_of_ids(wanted, known, name):
    """The chosen ids in the order of ``known``. None and "all" mean every one."""
    known = list(known)
    if wanted is None or wanted == "all":
        return known
    if not isinstance(wanted, list) or not wanted or any(item not in known for item in wanted):
        raise ApiError("%s must be a list of: %s" % (name, ", ".join(known)))
    return [item for item in known if item in wanted]


def positive_int_arg(name, default):
    """A whole number from the query string, 1 or higher."""
    raw = request.args.get(name, "").strip()
    if not raw:
        return default
    # The length cap keeps the number inside what SQLite can hold.
    if not raw.isascii() or not raw.isdigit() or len(raw) > 9 or int(raw) < 1:
        raise ApiError("%s must be a whole number, 1 or higher" % name)
    return int(raw)


def date_arg(name):
    """A day from the query string, or None."""
    raw = request.args.get(name, "").strip()
    if not raw:
        return None
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        raise ApiError("%s must be a date like 2026-01-31" % name) from None


def moment_arg(name, *, day_included=False):
    """A day or a moment from the query string as local time of this server, or None.

    A day means its start, or its end with ``day_included``. A moment with a time zone lets
    a browser elsewhere ask for its own days.
    """
    raw = request.args.get(name, "").strip()
    if "T" not in raw:
        day = date_arg(name)
        return day + timedelta(days=1) if day and day_included else day
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone().replace(tzinfo=None)
    except (ValueError, OverflowError, OSError):  # the last two: a year this computer cannot convert
        raise ApiError("%s must be a date like 2026-01-31" % name) from None


def choice_list_arg(name, options):
    """The values of a comma-separated argument, each one of ``options``."""
    values = tuple(v.strip() for v in request.args.get(name, "").split(",") if v.strip())
    if any(value not in options for value in values):
        raise ApiError("%s must be one or more of: %s" % (name, ", ".join(options)))
    return values


def text_arg(name, max_length=200):
    """A text from the query string, '' without one."""
    value = request.args.get(name, "").strip()
    if len(value) > max_length:
        raise ApiError("%s must be at most %d characters" % (name, max_length))
    return value


def database_errors(message):
    """Answer a database error with a 500 and this message, never with an empty list."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            try:
                return view(*args, **kwargs)
            except SQLAlchemyError as exc:
                db.session.rollback()
                logging.error("%s: %s", message, clean_log_text(exc))
                return jsonify({"error": message}), 500

        return wrapper

    return decorator


log_query_errors = database_errors("The logs could not be read from the database")
log_delete_errors = database_errors("Nothing was deleted, because of a database error")
