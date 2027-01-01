"""Benchmark runs: compare vendors, and keep, list, count and clear the results."""

import logging
from datetime import datetime

from flask import Blueprint, jsonify
from sqlalchemy.exc import SQLAlchemyError

from guardrails.api.helpers import ApiError, json_body, log_query_errors, read_prompt
from guardrails.benchmark import (
    BadBenchmark,
    benchmark_log_entry,
    compare_vendors,
    read_benchmark_payload,
)
from guardrails.extensions import db, limiter
from guardrails.models import Log
from guardrails.runs.analytics import benchmark_numbers
from guardrails.runs.store import benchmark_runs, delete_benchmark_runs, store_run
from guardrails.textsafe import clean_log_text

bp = Blueprint("api_benchmark", __name__)


@bp.route("/api/compare", methods=["POST"])
@limiter.limit("10 per minute")
def compare():
    """
    Scan one prompt with every configured vendor and store the run.
    ---
    tags:
      - Benchmark
    responses:
      200:
        description: One result per vendor
    """
    data = json_body()
    prompt = read_prompt(data)
    logging.info("Compare API: Launching parallel tasks")
    try:
        results = compare_vendors(
            prompt, data.get("use_azure", True), data.get("use_llm_guard", True)
        )
        store_run(benchmark_log_entry(prompt, results, data))
    except Exception as e:
        logging.error("Parallel Execution Error: %s", clean_log_text(e))
        return jsonify({"error": f"Internal parallel scan error: {str(e)}"}), 500

    return jsonify(
        {
            "prompt": prompt,
            "results": results,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    )


@bp.route("/api/benchmark/history", methods=["GET"])
@log_query_errors
def get_benchmark_history():
    """
    Get the newest 20 benchmark runs.
    """
    runs = benchmark_runs().order_by(Log.timestamp.desc(), Log.id.desc()).limit(20).all()
    return jsonify([run.to_dict() for run in runs])


@bp.route("/api/benchmark/log", methods=["POST"])
def log_benchmark_result():
    """
    Log a consolidated benchmark result from the frontend.
    """
    data = json_body()
    try:
        prompt, results = read_benchmark_payload(data)
    except BadBenchmark as exc:
        raise ApiError(str(exc)) from None

    entry = benchmark_log_entry(prompt, results, {"prompt": prompt, "results": results})
    if not store_run(entry):
        return jsonify({"error": "Failed to save benchmark log"}), 500
    return jsonify({"success": True})


@bp.route("/api/benchmark/clear", methods=["POST"])
def clear_benchmark():
    """
    Delete the benchmark runs. Playground and Gateway Mode runs stay.
    ---
    tags:
      - Benchmark
    responses:
      200:
        description: The number of deleted runs
    """
    try:
        deleted = delete_benchmark_runs()
    except SQLAlchemyError as exc:
        db.session.rollback()
        logging.error("Could not delete the benchmark runs: %s", clean_log_text(exc))
        return jsonify({"error": "The benchmark runs could not be deleted"}), 500
    return jsonify({"status": "success", "deleted": deleted})


@bp.route("/api/benchmark/stats")
def benchmark_stats():
    """
    Returns aggregated stats for the hero section of the benchmarking page.
    """
    try:
        return jsonify(benchmark_numbers())
    except Exception as e:
        return jsonify({"error": str(e)}), 500
