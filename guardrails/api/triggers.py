"""The older list of example prompts: the scenarios that are one prompt and nothing else."""

from flask import Blueprint, jsonify

from guardrails.api.scenarios import read_library
from guardrails.library import is_single_prompt

bp = Blueprint("api_triggers", __name__)


@bp.route("/api/triggers", methods=["GET"])
def get_triggers():
    """
    Get the example prompts. /api/scenarios has the whole library.
    ---
    tags:
      - Scenarios
    responses:
      200:
        description: >
          A list of scenarios that are a single prompt. Each one has id, title, category, prompt
          and expect (block or allow), and the other fields of /api/scenarios
    """
    return jsonify([s for s in read_library()["scenarios"] if is_single_prompt(s)])
