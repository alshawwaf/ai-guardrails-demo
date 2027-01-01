"""The scenario library."""

import logging

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError
from guardrails.library import load_library
from guardrails.textsafe import clean_log_text

bp = Blueprint("api_scenarios", __name__)


def read_library():
    """The library, or an error the page can show."""
    try:
        return load_library()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        logging.error("Could not read the scenario library: %s", clean_log_text(exc))
        raise ApiError("The scenarios could not be read on the server", 500) from exc


@bp.route("/api/scenarios", methods=["GET"])
def get_scenarios():
    """
    Get the scenario library.
    ---
    tags:
      - Scenarios
    responses:
      200:
        description: >
          groups, requirements (what a policy needs, by id), system_prompts (the presets) and
          scenarios. Send the id of a scenario to /api/analyze, or its parts to change them first
    """
    return jsonify(read_library())
