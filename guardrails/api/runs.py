"""One saved run, with its trace."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, log_query_errors
from guardrails.benchmark.entry import rows_of_run
from guardrails.runs.store import find_run
from guardrails.trace import with_curl

bp = Blueprint("api_runs", __name__)


@bp.route("/api/runs/<run_id>", methods=["GET"])
@log_query_errors
def get_run(run_id):
    """
    Get one saved run with its trace.
    ---
    tags:
      - Logs
    parameters:
      - name: run_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: >
          The run as in /api/logs, and trace. trace is null for benchmark and gateway runs
          and for runs of older versions; verdict is set for them too. vendors has one row per
          vendor of a benchmark run, as in /api/benchmark/history, else null
      404:
        description: There is no run with this id
    """
    run = find_run(run_id)
    if run is None:
        raise ApiError("There is no run with this id", 404)
    return jsonify({
        **run.to_dict(),
        "trace": with_curl(run.trace_json),
        "vendors": rows_of_run(run) if run.kind == "benchmark" else None,
    })
