"""The numbers on the Dashboard."""

from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request

from guardrails.api.helpers import ApiError, log_query_errors, moment_arg, text_arg
from guardrails.runs.analytics import LONGEST_PERIOD, dashboard_numbers, period_since
from guardrails.runs.search import TIME_SPANS

bp = Blueprint("api_analytics", __name__)
MINUTES_A_DAY = 24 * 60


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
        enum: ['1h', '24h', '7d', '30d']
        default: '24h'
      - name: since
        in: query
        type: string
        format: date-time
        description: >
          A moment with its time zone, at most 30 days ago. Used instead of range, for example
          to count only the runs of one demo
      - name: utc_offset
        in: query
        type: integer
        description: >
          Minutes between the clock of the reader and UTC, 60 for UTC+1. The days and hours of
          the timeline are then those of the reader. Without it they are those of the server
    responses:
      200:
        description: >
          total_runs counts every playground and Gateway Mode run, total_scans those in
          which at least one scan gave an answer, also when the model failed afterwards.
          success_rate is the blocked share of total_scans in percent.
          timeline_points has every interval in order, also the empty ones. latency.steps and
          models have the median and the time that 95 percent of the runs do not exceed.
          recent_runs are the newest runs of the time asked for, recent_logs the newest of all
      400:
        description: An argument has another value
    """
    name, start = _requested_start()
    return jsonify({"range": name, **dashboard_numbers(period_since(start, _requested_zone()))})


def _requested_start():
    """The name of the time the request asks for, and its start."""
    now, start = datetime.now(), moment_arg("since")
    if start:
        if start < now - LONGEST_PERIOD:
            raise ApiError("since must be at most %d days ago" % LONGEST_PERIOD.days)
        return "since", min(start, now)  # the clock of a browser can be ahead
    name = text_arg("range") or "24h"
    if name not in TIME_SPANS:
        raise ApiError("range must be one of: %s" % ", ".join(TIME_SPANS))
    return name, now - TIME_SPANS[name]


def _requested_zone():
    raw = request.args.get("utc_offset", "").strip()
    if not raw:
        return None
    try:
        minutes = int(raw)
        if abs(minutes) >= MINUTES_A_DAY:
            raise ValueError
    except ValueError:
        raise ApiError("utc_offset must be a number of minutes, such as -300") from None
    return timezone(timedelta(minutes=minutes))
