"""The LLM Guard models: downloaded or not, on or off."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, as_bool, json_body
from guardrails.limits import MODEL_DOWNLOADS, limiter
from guardrails.scanners.llm_guard import service, store
from guardrails.scanners.llm_guard.catalogue import SCANNERS, find_scanner
from guardrails.scanners.llm_guard.vendor import NOT_INSTALLED

bp = Blueprint("api_models", __name__)


def _requested_scanner(data):
    """(id as it was sent, scanner)"""
    model_id = data.get("id")
    if not model_id or not isinstance(model_id, str) or len(model_id) > 100:
        raise ApiError("Model ID is required")
    scanner = find_scanner(model_id)
    if scanner is None:
        raise ApiError("Unknown model or scanner", 404)
    return model_id, scanner


def _model_status(scanner, active):
    download = store.download_status(scanner)
    return {
        "id": scanner.model_id,
        "parent_key": scanner.key,
        "name": scanner.model_name,
        "scanner": scanner.label,
        "description": scanner.description,
        "size": scanner.size,
        "repository": scanner.repo,
        "downloaded": download["state"] == "downloaded",
        "download": download,
        "active": scanner.key in active,
        "loaded": service.is_loaded(scanner),
    }


@bp.route("/api/models/status", methods=["GET"])
def get_models_status():
    """
    Get the LLM Guard models: downloaded or not, on or off.
    ---
    tags:
      - LLM Guard
    responses:
      200:
        description: >
          One entry per model. download has state (not_downloaded, downloading, downloaded or
          failed), progress in percent and error. Ask again while one is downloading
    """
    active = service.active_scanners()
    return jsonify([_model_status(scanner, active) for scanner in SCANNERS.values()])


@bp.route("/api/models/toggle", methods=["POST"])
def toggle_model():
    """
    Switch an LLM Guard scanner on or off. The choice is kept.
    ---
    tags:
      - LLM Guard
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [id, enabled]
          properties:
            id:
              type: string
              description: An id from /api/models/status
            enabled:
              type: boolean
    responses:
      200:
        description: active_models has the scanners that are on now
    """
    data = json_body()
    _, scanner = _requested_scanner(data)
    active = service.switch_scanner(scanner, as_bool(data.get("enabled", False)))
    return jsonify({"success": True, "active_models": active})


@bp.route("/api/models/download", methods=["POST"])
@limiter.limit(MODEL_DOWNLOADS)
def download_model():
    """
    Download an LLM Guard model in the background. Does not switch the scanner on.
    ---
    tags:
      - LLM Guard
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [id]
          properties:
            id:
              type: string
              description: An id from /api/models/status
    responses:
      200:
        description: The model is already there
      202:
        description: The download runs. Follow it with /api/models/status
      503:
        description: LLM Guard is not installed on this server
    """
    model_id, scanner = _requested_scanner(json_body())
    if not service.is_installed():
        raise ApiError(NOT_INSTALLED, 503)
    ready = store.is_downloaded(scanner)
    if not ready:
        store.start_download(scanner)
    return jsonify({
        "success": True,
        "message": "Model %s is %s" % (model_id, "downloaded" if ready else "downloading"),
        "download": store.download_status(scanner),
    }), 200 if ready else 202
