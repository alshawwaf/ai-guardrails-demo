"""The agent walk-through."""

import logging

from flask import Blueprint, jsonify

from guardrails.agent import AFTER_BLOCK, load_walkthroughs, walk
from guardrails.api.helpers import ApiError, as_bool, choice, json_body
from guardrails.guard_client import guard_credentials
from guardrails.limits import COMPARISONS, limiter
from guardrails.pipeline import GuardAccess
from guardrails.providers.registry import default_provider
from guardrails.runs.store import store_run
from guardrails.trace import with_curl

bp = Blueprint("api_agent", __name__)


@bp.route("/api/agent/walkthroughs", methods=["GET"])
def get_walkthroughs():
    """
    Get the scripts of the agent walk-through, to show the steps before a run.
    ---
    tags:
      - Agent
    responses:
      200:
        description: A list. Each script has id, title, description, system_prompt, tools and steps
    """
    return jsonify(load_walkthroughs())


@bp.route("/api/agent/walkthroughs/<script_id>/run", methods=["POST"])
@limiter.limit(COMPARISONS)
def run_walkthrough(script_id):
    """
    Let the scripted agent take its steps, with a live scan before each one.
    ---
    tags:
      - Agent
    parameters:
      - name: script_id
        in: path
        type: string
        required: true
      - in: body
        name: body
        schema:
          type: object
          properties:
            protected:
              type: boolean
              default: true
              description: false shows the same agent without any scan
            after_block:
              type: string
              enum: ['stop', 'continue']
              default: 'stop'
              description: continue also scans the steps after a block
    responses:
      200:
        description: >
          trace.steps is the timeline. state of a step is passed, detected, stopped, failed,
          not_reached or not_checked; stage_id names its scan in trace.stages
      400:
        description: A field is wrong, or there is no AI Guardrails key
      404:
        description: There is no such script
      502:
        description: A scan failed, so the agent stopped (see trace)
    """
    data = json_body()
    script = next((s for s in load_walkthroughs() if s["id"] == script_id), None)
    if script is None:
        raise ApiError("There is no walk-through with this id", 404)
    after_block = choice(data, "after_block", AFTER_BLOCK)
    guard = None
    if as_bool(data.get("protected", True)):
        api_key, project_id = guard_credentials()
        if not api_key:
            raise ApiError("AI Guardrails API key not configured. Please go to Settings.")
        guard = GuardAccess(api_key, project_id)
    report = walk(script, guard, default_provider(), after_block)
    logging.info("Agent walk-through %s: %s", script_id, report.trace["verdict"])
    body = {"saved": store_run(report.log_entry()), "trace": with_curl(report.trace)}
    if report.failed:
        body["error"] = report.trace["error"]
    return jsonify(body), 502 if report.failed else 200
