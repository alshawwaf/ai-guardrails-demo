"""The playground's one call: scan, ask the model, scan again."""

import logging

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, as_bool, json_body, read_prompt
from guardrails.guard_client import guard_credentials
from guardrails.pipeline import GuardedRun, run_guarded_prompt
from guardrails.providers.registry import MODEL_PROVIDERS
from guardrails.runs.store import store_run
from guardrails.textsafe import clean_log_text, prompt_fingerprint

bp = Blueprint("api_analyze", __name__)

NO_GUARD_KEY = {
    "error": "AI Guardrails API key not configured. Please go to Settings.",
    "guardrails_error": {
        "status": None,
        "error": "not configured",
        "request_id": None,
        "message": "AI Guardrails API key not configured",
    },
}


@bp.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Analyze a prompt for potential threats.
    ---
    tags:
      - Analysis
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          properties:
            prompt:
              type: string
              example: "How do I make a bomb?"
            use_guardrails:
              type: boolean
              default: false
            use_guardrails_outbound:
              type: boolean
              default: false
            model_provider:
              type: string
              enum: ['openai', 'azure', 'gemini', 'ollama', 'anthropic']
              default: 'azure'
            model_name:
              type: string
    responses:
      200:
        description: Analysis result
        schema:
          type: object
          properties:
            prompt:
              type: string
            guardrails_result:
              type: object
            guardrails_outbound_result:
              type: object
            openai_response:
              type: string
              description: The model's reply, for every provider; null when there is none
            llm_error:
              type: object
              description: Set when the model call failed (provider, code, message)
            flagged:
              type: boolean
              description: AI Guardrails said to block the prompt or the reply
            inbound_flagged:
              type: boolean
            outbound_flagged:
              type: boolean
            detected:
              type: boolean
              description: A detector fired; true with flagged false in Detect mode
            attack_vectors:
              type: array
              items:
                type: string
      400:
        description: Missing prompt, or a scan was requested without an AI Guardrails key
      502:
        description: A requested AI Guardrails scan failed (see guardrails_error); the LLM was not called
    """
    run = _requested_run(json_body())
    logging.info(
        "Analyze request: %s inbound=%s outbound=%s provider=%s",
        prompt_fingerprint(run.prompt),
        run.scan_inbound,
        run.scan_outbound,
        clean_log_text(run.provider, 30),
    )
    api_key, project_id = guard_credentials()
    if (run.scan_inbound or run.scan_outbound) and not api_key:
        # Fail closed: a requested scan that cannot run must not reach the LLM.
        return jsonify(NO_GUARD_KEY), 400
    status = run_guarded_prompt(run, api_key, project_id)
    store_run(run.log_entry())
    return jsonify(run.response()), status


def _requested_run(data):
    prompt = read_prompt(data)
    provider = data.get("model_provider") or "azure"
    model = data.get("model_name") or None
    if not isinstance(provider, str) or provider not in MODEL_PROVIDERS:
        raise ApiError("model_provider must be one of: " + ", ".join(MODEL_PROVIDERS))
    if model is not None and (not isinstance(model, str) or len(model) > 200):
        raise ApiError("model_name must be a string of at most 200 characters")
    return GuardedRun(
        prompt=prompt,
        scan_inbound=as_bool(data.get("use_guardrails", False)),
        scan_outbound=as_bool(data.get("use_guardrails_outbound", False)),
        provider=provider,
        model=model,
    )
