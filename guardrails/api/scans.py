"""One prompt, one vendor."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, json_body, read_prompt
from guardrails.benchmark import guard_scan_config
from guardrails.scanners import azure_content_safety
from guardrails.scanners.azure_content_safety import scan_with_azure
from guardrails.scanners.lakera import scan_guardrails_wrapper
from guardrails.scanners.llm_guard import scan_with_llm_guard

bp = Blueprint("api_scans", __name__)


@bp.route("/api/scan/guardrails", methods=["POST"])
def scan_guardrails_endpoint():
    prompt = read_prompt(json_body())
    config = guard_scan_config()
    if not config["api_key"]:
        raise ApiError("AI Guardrails API key not configured")
    return jsonify(scan_guardrails_wrapper(prompt, config))


@bp.route("/api/scan/azure", methods=["POST"])
def scan_azure_endpoint():
    prompt = read_prompt(json_body())
    if not azure_content_safety.is_configured():
        raise ApiError("Azure Content Safety not configured")
    return jsonify(scan_with_azure(prompt, azure_content_safety.saved_config()))


@bp.route("/api/scan/llmguard", methods=["POST"])
def scan_llmguard_endpoint():
    return jsonify(scan_with_llm_guard(read_prompt(json_body())))
