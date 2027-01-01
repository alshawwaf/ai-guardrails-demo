"""The numbers on the Dashboard."""

from flask import Blueprint, jsonify, request

from guardrails.api.helpers import ApiError, log_query_errors
from guardrails.runs.analytics import TIME_RANGES, dashboard_numbers

bp = Blueprint("api_analytics", __name__)


@bp.route("/api/analytics", methods=["GET"])
@log_query_errors
def get_analytics():
    """
    Get the numbers of the Dashboard. Benchmark runs are only counted in kinds.
    ---
    tags:
      - Analytics
    parameters:
      - name: range
        in: query
        type: string
        enum: ['1h', '24h', '7d']
        default: '24h'
    responses:
      200:
        description: >
          total_runs counts every playground and Gateway Mode run, total_scans those with a
          scan result. success_rate is the blocked share of total_scans in percent.
          timeline_points has every interval in order, also the empty ones
      400:
        description: range has another value
    """
    range_name = request.args.get("range") or "24h"
    if range_name not in TIME_RANGES:
        raise ApiError("range must be one of: %s" % ", ".join(TIME_RANGES))
    return jsonify(dashboard_numbers(range_name))
