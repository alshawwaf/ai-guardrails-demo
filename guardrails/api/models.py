"""The LLM Guard models: downloaded or not, on or off."""

import logging

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, as_bool, json_body
from guardrails.scanners.llm_guard import (
    NOT_INSTALLED_MSG,
    active_scanner_names,
    download_scanner,
    find_llm_guard_model,
    llm_guard_installed,
    models_status,
    switch_scanner,
)
from guardrails.textsafe import clean_log_text

bp = Blueprint("api_models", __name__)


def _requested_model(data):
    """(model id, scanner name, option) of the model named in the request."""
    model_id = data.get("id")
    if not model_id or not isinstance(model_id, str) or len(model_id) > 100:
        raise ApiError("Model ID is required")
    found = find_llm_guard_model(model_id)
    if found is None:
        raise ApiError("Unknown model or scanner", 404)
    return (model_id, *found)


@bp.route("/api/models/status", methods=["GET"])
def get_models_status():
    """Get the download status of all LLM Guard models."""
    return jsonify(models_status())


@bp.route("/api/models/toggle", methods=["POST"])
def toggle_model():
    """Enable or disable a specific LLM Guard model."""
    data = json_body()
    _, scanner, option = _requested_model(data)
    enabled = as_bool(data.get("enabled", False))
    switch_scanner(scanner, option, enabled)
    return jsonify({"success": True, "active_models": active_scanner_names()})


@bp.route("/api/models/download", methods=["POST"])
def download_model():
    """Trigger a download for a specific LLM Guard model."""
    model_id, scanner, option = _requested_model(json_body())
    if not llm_guard_installed():
        raise ApiError(NOT_INSTALLED_MSG, 503)
    logging.info("Model download requested: %s", clean_log_text(model_id, 100))
    try:
        download_scanner(scanner, option)
    except Exception as exc:
        logging.error("Model download failed: %s", clean_log_text(exc))
        return jsonify({"error": "Download failed: %s" % clean_log_text(exc)}), 500
    return jsonify(
        {"success": True, "message": f"Model {model_id} downloaded successfully"}
    )
