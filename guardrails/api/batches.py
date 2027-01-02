"""Run all: many scenarios in the background, expected against actual."""

import logging

from flask import Blueprint, current_app, jsonify

from guardrails.api.analyze import guard_access, requested_run
from guardrails.api.helpers import ApiError, choice, choice_of_ids, json_body, log_query_errors
from guardrails.api.scenarios import read_library
from guardrails.batch import EXTENSION, saved_batch
from guardrails.jobs import JobIsRunning
from guardrails.limits import JOB_STARTS, limiter
from guardrails.runs.store import without_deleted_runs

PAUSE_MAX_SECONDS = 30
_OPTIONS = ("model_provider", "model_name", "on_personal_data")

bp = Blueprint("api_batches", __name__)


def _batches():
    return current_app.extensions[EXTENSION]


@bp.route("/api/scenarios/runs", methods=["POST"])
@limiter.limit(JOB_STARTS)
def start_batch():
    """
    Run scenarios in the background. Both scans are always on.
    ---
    tags:
      - Scenarios
    parameters:
      - in: body
        name: body
        schema:
          type: object
          example:
            scenarios: all
            mode: scan_only
          properties:
            scenarios:
              description: all (the default), or a list of ids from /api/scenarios
            mode:
              type: string
              enum: ['scan_only', 'full']
              default: 'scan_only'
              description: >
                scan_only asks AI Guardrails and no model; scenarios about a bad reply use the
                reply that is written in the library. full asks the model too
            on_personal_data:
              type: string
              enum: ['block', 'mask']
            model_provider:
              type: string
            model_name:
              type: string
            pause_seconds:
              type: number
              description: Wait between two runs, for a provider with a low rate limit
    responses:
      202:
        description: The batch, as /api/scenarios/runs/{batch_id} returns it
      400:
        description: A field is wrong, or there is no AI Guardrails key
      409:
        description: Another batch is running
    """
    data = json_body()
    library = {scenario["id"]: scenario for scenario in read_library()["scenarios"]}
    ids = choice_of_ids(data.get("scenarios"), library, "scenarios")
    options = {name: data[name] for name in _OPTIONS if name in data}
    options["mode"] = choice(data, "mode", ("scan_only", "full"))
    requests = [requested_run({**options, "scenario": scenario_id, "use_guardrails": True,
                               "use_guardrails_outbound": True}) for scenario_id in ids]
    pause = data.get("pause_seconds") or 0
    if isinstance(pause, bool) or not isinstance(pause, (int, float)) or not 0 <= pause <= PAUSE_MAX_SECONDS:
        raise ApiError("pause_seconds must be a number from 0 to %d" % PAUSE_MAX_SECONDS)
    try:
        batch = _batches().start(requests, guard_access(requests[0]), pause)
    except JobIsRunning:
        raise ApiError("The scenarios are already running. Wait for them or cancel", 409) from None
    logging.info("Scenario batch %s: %d scenario(s), %s", batch.id, len(requests), options["mode"])
    return jsonify(batch.snapshot()), 202


@bp.route("/api/scenarios/runs", methods=["GET"])
def list_batches():
    """
    List the batches since the last start of the app, the newest first.
    ---
    tags:
      - Scenarios
    responses:
      200:
        description: >
          batches, each with id, state, started_at and progress. An empty list when none ran.
          Read one with /api/scenarios/runs/{batch_id}
    """
    names = ("id", "state", "started_at", "progress")
    snapshots = [batch.snapshot() for batch in _batches().all()]
    return jsonify({"batches": [{name: batch[name] for name in names} for batch in snapshots]})


@bp.route("/api/scenarios/runs/<batch_id>", methods=["GET"])
@log_query_errors
def get_batch(batch_id):
    """
    Get a batch of scenarios, also while it runs. Ask about once a second.
    ---
    tags:
      - Scenarios
    parameters:
      - name: batch_id
        in: path
        type: string
        required: true
        description: The id of a batch, or latest
    responses:
      200:
        description: >
          state (running, paused, done, cancelled, stopped with a problem, or incomplete when runs were
          deleted), progress, items and summary. problem says why it stopped, problem_error is the
          error of the last scan when that was the reason, as in a trace. An item has expect, verdict, outcome
          (as_expected, not_blocked, missed, not_covered, false_alarm, not_judged or failed) and
          run_id for /api/runs/{run_id}
      404:
        description: There is no such batch
    """
    batch = _batches().newest() if batch_id == "latest" else _batches().find(batch_id)
    found = without_deleted_runs(batch.snapshot()) if batch else saved_batch(batch_id)
    if found is None:
        raise ApiError("There is no batch with this id", 404)
    return jsonify(found)


def _change(batch_id, change):
    """Call pause, resume or cancel of a batch that is kept in memory."""
    batch = _batches().find(batch_id)
    if batch is None:
        raise ApiError("There is no batch with this id", 404)
    getattr(batch, change)()
    return jsonify(batch.snapshot())


@bp.route("/api/scenarios/runs/<batch_id>/cancel", methods=["POST"])
def cancel_batch(batch_id):
    """
    Stop a batch. The run that is on its way still finishes.
    ---
    tags:
      - Scenarios
    parameters:
      - name: batch_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: The batch
      404:
        description: There is no such batch, or it ran before the last restart
    """
    return _change(batch_id, "cancel")


@bp.route("/api/scenarios/runs/<batch_id>/pause", methods=["POST"])
def pause_batch(batch_id):
    """
    Pause a batch. The run that is on its way still finishes.
    ---
    tags:
      - Scenarios
    parameters:
      - name: batch_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: The batch. It waits until it is resumed or cancelled
      404:
        description: There is no such batch, or it ran before the last restart
    """
    return _change(batch_id, "pause")


@bp.route("/api/scenarios/runs/<batch_id>/resume", methods=["POST"])
def resume_batch(batch_id):
    """
    Go on with a paused batch.
    ---
    tags:
      - Scenarios
    parameters:
      - name: batch_id
        in: path
        type: string
        required: true
    responses:
      200:
        description: The batch
      404:
        description: There is no such batch, or it ran before the last restart
    """
    return _change(batch_id, "resume")
