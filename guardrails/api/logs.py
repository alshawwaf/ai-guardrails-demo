"""Saved runs: list, delete, export."""

from datetime import datetime
from itertools import chain

from flask import Blueprint, Response, current_app, jsonify, request

from guardrails.api.helpers import (
    ApiError,
    choice_list_arg,
    log_delete_errors,
    log_query_errors,
    moment_arg,
    positive_int_arg,
    text_arg,
)
from guardrails.batch import EXTENSION as BATCHES
from guardrails.benchmark.jobs import EXTENSION as BENCHMARKS
from guardrails.limits import EXPORTS, LOG_SEARCHES, limiter
from guardrails.runs.export import logs_as_csv, logs_as_json
from guardrails.runs.search import (
    SORT_COLUMNS,
    TIME_SPANS,
    UNKNOWN,
    RunFilter,
    count_choices,
    filter_choices,
    find_runs,
    in_parts,
    matching_runs,
)
from guardrails.runs.store import delete_run, delete_runs
from guardrails.security.audit import audit
from guardrails.verdicts import KINDS, VERDICTS

LOGS_PER_PAGE_MAX = 200
bp = Blueprint("api_logs", __name__)


FILTER_ARGS = frozenset({
    "range", "start_date", "end_date", "q", "kind", "verdict", "provider", "model", "attack_vector"})


def _requested_filter():
    """Which runs the request asks for. The list, the exports and the deletion read the same
    arguments, so an export holds and a deletion removes what the page shows."""
    sort = request.args.get("sort", "").strip() or "-time"
    column = sort.lstrip("-") if sort.count("-") <= 1 else ""
    if column not in SORT_COLUMNS:
        raise ApiError("sort must be one of: %s. A - in front turns the order around"
                       % ", ".join(SORT_COLUMNS))
    return RunFilter(
        start=_requested_start(),
        end=moment_arg("end_date", day_included=True),
        text=text_arg("q"),
        kinds=choice_list_arg("kind", KINDS),
        verdicts=choice_list_arg("verdict", (*VERDICTS, UNKNOWN)),
        provider=text_arg("provider"),
        model=text_arg("model"),
        attack_vector=text_arg("attack_vector"),
        sort=column,
        descending=sort.startswith("-"),
    )


def _requested_start():
    span = text_arg("range")
    if not span:
        return moment_arg("start_date")
    if span not in TIME_SPANS:
        raise ApiError("range must be one of: %s" % ", ".join(TIME_SPANS))
    return datetime.now() - TIME_SPANS[span]


def _requested_logs():
    return find_runs(_requested_filter())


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
      - name: range
        in: query
        type: string
        enum: ['1h', '24h', '7d', '30d']
        description: The last hour, day, 7 or 30 days. Used instead of start_date
      - name: start_date
        in: query
        type: string
        format: date
        description: Start date (YYYY-MM-DD), or a moment with its time zone
      - name: end_date
        in: query
        type: string
        format: date
        description: End date (YYYY-MM-DD), included. A moment is the first one left out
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
        description: >
          List of logs and pagination info. counts has the number of runs per verdict and
          per kind, each without the filter of its own name
      400:
        description: A parameter is not a valid number or date
    """
    page = positive_int_arg("page", 1)
    per_page = min(positive_int_arg("per_page", 20), LOGS_PER_PAGE_MAX)
    wanted = _requested_filter()
    query = find_runs(wanted)
    total_logs = query.count()
    total_pages = (total_logs + per_page - 1) // per_page  # Ceiling division
    logs = query.offset((page - 1) * per_page).limit(per_page).all()
    return jsonify(
        {
            "logs": [log.to_dict() for log in logs],
            "counts": count_choices(wanted),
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
    Delete every run, the benchmark runs too. With the filters of /api/logs, only those runs.
    ---
    tags:
      - Logs
    parameters:
      - name: expected
        in: query
        type: integer
        description: >
          Delete only when this many runs match, for a caller that has shown the number
    responses:
      200:
        description: The runs are deleted. deleted says how many
      400:
        description: A filter is unknown or has a wrong value. Nothing is deleted
      409:
        description: Another number of runs matches now. Nothing is deleted
    """
    # A misspelled filter must not turn into "delete everything".
    unknown = sorted(set(request.args) - FILTER_ARGS - {"expected"})
    if unknown:
        raise ApiError("Nothing was deleted. Unknown filter: %s" % ", ".join(unknown))
    expected = positive_int_arg("expected", None)
    found = delete_runs(matching_runs(_requested_filter()), expected)
    if expected is not None and found != expected:
        raise ApiError("Nothing was deleted, because the number of runs has changed to %d" % found,
                       409, found=found)
    if not set(request.args) - {"expected"}:
        for jobs in (BATCHES, BENCHMARKS):
            current_app.extensions[jobs].forget_finished()
    filters = ", ".join("%s=%s" % pair for pair in request.args.items() if pair[0] != "expected")
    audit("Runs deleted" if filters else "All runs deleted",
          "%d run(s)%s" % (found, ", " + filters if filters else ""))
    return jsonify({"success": True, "deleted": found})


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
