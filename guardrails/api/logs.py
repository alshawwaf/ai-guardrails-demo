"""Saved runs: list, delete, export."""

from datetime import datetime
from itertools import chain

from flask import Blueprint, Response, jsonify, request

from guardrails.api.helpers import (
    ApiError,
    choice_list_arg,
    date_arg,
    log_delete_errors,
    log_query_errors,
    positive_int_arg,
    text_arg,
)
from guardrails.limits import EXPORTS, LOG_SEARCHES, limiter
from guardrails.runs.export import logs_as_csv, logs_as_json
from guardrails.runs.search import SORT_COLUMNS, UNKNOWN, RunFilter, filter_choices, find_runs, in_parts
from guardrails.runs.store import delete_all_runs, delete_run
from guardrails.security.audit import audit
from guardrails.verdicts import KINDS, VERDICTS

LOGS_PER_PAGE_MAX = 200
bp = Blueprint("api_logs", __name__)


def _requested_logs():
    """Query for the runs that the request asks for. The list and the exports read the
    same arguments, so an export holds what the page shows."""
    sort = request.args.get("sort", "").strip() or "-time"
    column = sort.lstrip("-") if sort.count("-") <= 1 else ""
    if column not in SORT_COLUMNS:
        raise ApiError("sort must be one of: %s. A - in front turns the order around"
                       % ", ".join(SORT_COLUMNS))
    return find_runs(RunFilter(
        start=date_arg("start_date"),
        end=date_arg("end_date"),
        text=text_arg("q"),
        kinds=choice_list_arg("kind", KINDS),
        verdicts=choice_list_arg("verdict", (*VERDICTS, UNKNOWN)),
        provider=text_arg("provider"),
        model=text_arg("model"),
        attack_vector=text_arg("attack_vector"),
        sort=column,
        descending=sort.startswith("-"),
    ))


@bp.route("/api/logs", methods=["GET"])
@limiter.limit(LOG_SEARCHES)
@log_query_errors
def get_logs():
    """
    Get paginated logs. The exports take the same filters.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
        description: Start date (YYYY-MM-DD)
      - name: end_date
        in: query
        type: string
        format: date
        description: End date (YYYY-MM-DD), included
      - name: q
        in: query
        type: string
        description: Text in the prompt, the error or the model name, or the id of a run
      - name: verdict
        in: query
        type: string
        description: >
          One or more verdicts, separated by commas. unknown finds runs without one
      - name: kind
        in: query
        type: string
        description: playground, benchmark or gateway, or several of them
      - name: provider
        in: query
        type: string
      - name: model
        in: query
        type: string
      - name: attack_vector
        in: query
        type: string
        description: Name of a detector that fired, as in attack_vectors
      - name: sort
        in: query
        type: string
        default: -time
        description: >
          time, duration, verdict, kind, provider, model or prompt. A - in front puts the
          highest value first
      - name: page
        in: query
        type: integer
        default: 1
      - name: per_page
        in: query
        type: integer
        default: 20
        description: Larger values than 200 are treated as 200
    responses:
      200:
        description: List of logs and pagination info
      400:
        description: A parameter is not a valid number or date
    """
    page = positive_int_arg("page", 1)
    per_page = min(positive_int_arg("per_page", 20), LOGS_PER_PAGE_MAX)
    query = _requested_logs()
    total_logs = query.count()
    total_pages = (total_logs + per_page - 1) // per_page  # Ceiling division
    logs = query.offset((page - 1) * per_page).limit(per_page).all()
    return jsonify(
        {
            "logs": [log.to_dict() for log in logs],
            "pagination": {
                "current_page": page,
                "per_page": per_page,
                "total_logs": total_logs,
                "total_pages": total_pages,
                "has_next": page < total_pages,
                "has_prev": page > 1,
            },
        }
    )


@bp.route("/api/logs/filters", methods=["GET"])
@log_query_errors
def get_log_filters():
    """
    Get the values that occur in the logs, for filter menus.
    ---
    tags:
      - Logs
    responses:
      200:
        description: kinds, verdicts, providers, models and attack_vectors
    """
    return jsonify(filter_choices())


@bp.route("/api/logs/<log_id>", methods=["DELETE"])
@log_delete_errors
def delete_log(log_id):
    """
    Delete a specific log entry.
    ---
    tags:
      - Logs
    parameters:
      - name: log_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: Log deleted successfully
      404:
        description: There is no run with this id
    """
    if not delete_run(log_id):
        raise ApiError("There is no run with this id", 404)
    audit("Run deleted", log_id)
    return jsonify({"success": True})


@bp.route("/api/logs", methods=["DELETE"])
@log_delete_errors
def clear_logs():
    """
    Delete every run, the benchmark runs too.
    ---
    tags:
      - Logs
    responses:
      200:
        description: All logs cleared successfully
    """
    audit("All runs deleted", "%d run(s)" % delete_all_runs())
    return jsonify({"success": True})


@bp.route("/api/logs/export/json", methods=["GET"])
@limiter.limit(EXPORTS)
@log_query_errors
def export_logs_json():
    """
    Export logs as JSON. Takes the filters and the order of /api/logs.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
      - name: end_date
        in: query
        type: string
        format: date
    responses:
      200:
        description: JSON file download
    """
    return _download(logs_as_json(in_parts(_requested_logs())), "json", "application/json")


@bp.route("/api/logs/export/csv", methods=["GET"])
@limiter.limit(EXPORTS)
@log_query_errors
def export_logs_csv():
    """
    Export logs as CSV. Takes the filters and the order of /api/logs.
    ---
    tags:
      - Logs
    parameters:
      - name: start_date
        in: query
        type: string
        format: date
      - name: end_date
        in: query
        type: string
        format: date
    responses:
      200:
        description: CSV file download
    """
    return _download(logs_as_csv(in_parts(_requested_logs())), "csv", "text/csv; charset=utf-8")


def _download(parts, ending, content_type):
    # The first runs are read here, so a database error is still answered as an error.
    first = [next(parts), next(parts, "")]
    filename = "guardrails_logs_%s.%s" % (datetime.now().strftime("%Y%m%d_%H%M%S"), ending)
    response = Response(chain(first, parts), content_type=content_type)
    response.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
    return response
