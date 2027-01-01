"""The example attack prompts."""

import logging

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError
from guardrails.library import load_library
from guardrails.textsafe import clean_log_text

bp = Blueprint("api_triggers", __name__)


def read_library():
    """The library, or an error the page can show."""
    try:
        return load_library()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        logging.error("Could not read the example prompts: %s", clean_log_text(exc))
        raise ApiError("The example prompts could not be read on the server", 500) from exc


@bp.route("/api/triggers", methods=["GET"])
def get_triggers():
    """
    Get list of attack triggers.
    ---
    tags:
      - Triggers
    responses:
      200:
        description: >
          Each one has id, title, category, prompt and expect (block, allow or null), and may
          have more
    """
    return jsonify(read_library())
