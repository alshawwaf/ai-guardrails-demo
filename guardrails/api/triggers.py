"""The example attack prompts."""

import json
import logging
import os

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError
from guardrails.config import basedir
from guardrails.textsafe import clean_log_text

bp = Blueprint("api_triggers", __name__)


@bp.route("/api/triggers", methods=["GET"])
def get_triggers():
    """
    Get list of attack triggers.
    ---
    tags:
      - Triggers
    responses:
      200:
        description: List of attack triggers
    """
    try:
        with open(os.path.join(basedir, "data", "triggers.json"), encoding="utf-8") as f:
            triggers = json.load(f)
        return jsonify(triggers)
    except (OSError, ValueError) as exc:
        logging.error("Could not read the example prompts: %s", clean_log_text(exc))
        raise ApiError("The example prompts could not be read on the server", 500) from exc
