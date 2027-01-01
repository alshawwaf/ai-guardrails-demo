"""Saved runs: list, delete, export."""

from datetime import datetime

from flask import Blueprint, jsonify, make_response

from guardrails.api.helpers import ApiError, date_arg, log_query_errors, positive_int_arg
from guardrails.runs.export import logs_as_csv, logs_as_json
from guardrails.runs.store import delete_all_runs, delete_run, logs_between_dates

LOGS_PER_PAGE_MAX = 200
bp = Blueprint("api_logs", __name__)


def _requested_logs():
    """Query for the logs of the days named in the request."""
    return logs_between_dates(date_arg("start_date"), date_arg("end_date"))


@bp.route("/api/logs", methods=["GET"])
@log_query_errors
def get_logs():
    """
    Get paginated logs.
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
        description: End date (YYYY-MM-DD)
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


@bp.route("/api/logs/<log_id>", methods=["DELETE"])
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
    return jsonify({"success": True})


@bp.route("/api/logs", methods=["DELETE"])
def clear_logs():
    """
    Clear all logs.
    ---
    tags:
      - Logs
    responses:
      200:
        description: All logs cleared successfully
    """
    delete_all_runs()
    return jsonify({"success": True})


@bp.route("/api/logs/export/json", methods=["GET"])
@log_query_errors
def export_logs_json():
    """
    Export logs as JSON.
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
    json_data = logs_as_json(_requested_logs())
    filename = f"guardrails_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    response = make_response(json_data)
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    response.headers["Content-Type"] = "application/json"
    return response


@bp.route("/api/logs/export/csv", methods=["GET"])
@log_query_errors
def export_logs_csv():
    """
    Export logs as CSV.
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
    csv_data = logs_as_csv(_requested_logs())
    filename = f"guardrails_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    response = make_response(csv_data)
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
