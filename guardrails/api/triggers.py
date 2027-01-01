"""The example attack prompts."""

import json
import logging
import os

from flask import Blueprint, jsonify

from guardrails.config import basedir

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
    except FileNotFoundError:
        return jsonify([])
    except Exception as e:
        logging.error(f"Failed to load triggers: {e}")
        return jsonify([])
