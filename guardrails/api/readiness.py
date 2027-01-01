"""What is missing for a demo, and a test for each connection."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, json_body
from guardrails.limits import CONNECTION_TESTS, limiter
from guardrails.readiness import SERVICES, check_readiness, try_service

bp = Blueprint("api_readiness", __name__)


@bp.route("/api/readiness", methods=["GET"])
def get_readiness():
    """
    Get what is ready for a demo and what to do next. Calls no other server.
    ---
    tags:
      - Settings
    responses:
      200:
        description: >
          checks (guard, project_mode, model, llm_guard), each with a state (ready, attention,
          not_tested, missing, failed, unknown or off), a message and an action. can_scan and
          can_ask_model sum them up. providers has the check of every model provider
    """
    return jsonify(check_readiness())


@bp.route("/api/settings/test", methods=["POST"])
@limiter.limit(CONNECTION_TESTS)
def run_service_test():
    """
    Test one connection with the saved settings.
    ---
    tags:
      - Settings
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required:
            - service
          properties:
            service:
              type: string
              enum: ['guardrails', 'openai', 'azure-openai', 'gemini', 'anthropic', 'ollama', 'azure-cs']
            model:
              type: string
              description: The model to ask, for a model provider. The default one without it
    responses:
      200:
        description: ok, and a message that says what worked or what to change
      400:
        description: There is no such service
    """
    data = json_body()
    service, model = data.get("service"), data.get("model") or None
    if service not in SERVICES:
        raise ApiError("service must be one of: " + ", ".join(SERVICES))
    if model is not None and (not isinstance(model, str) or len(model) > 200):
        raise ApiError("model must be a string of at most 200 characters")
    return jsonify(try_service(service, model))
