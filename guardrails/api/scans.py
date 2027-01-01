"""One prompt, one vendor."""

from flask import Blueprint, jsonify

from guardrails.api.helpers import ApiError, json_body, read_prompt
from guardrails.benchmark.compare import safe_scan
from guardrails.limits import SCANS, limiter
from guardrails.scanners.registry import VENDORS

bp = Blueprint("api_scans", __name__)


def _scan(vendor_id, needs_setup=True):
    prompt = read_prompt(json_body())
    vendor = VENDORS[vendor_id]
    config = vendor.read_config()
    problem = vendor.setup_problem(config)
    if problem and needs_setup:
        raise ApiError(problem)
    return jsonify(safe_scan(vendor, [{"role": "user", "content": prompt}], config))


@bp.route("/api/scan/guardrails", methods=["POST"])
@limiter.limit(SCANS)
def scan_guardrails_endpoint():
    """
    Scan a prompt with AI Guardrails.
    ---
    tags:
      - Benchmark
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [prompt]
          properties:
            prompt:
              type: string
    responses:
      200:
        description: The result of the vendor. Read state first
    """
    return _scan("guardrails")


@bp.route("/api/scan/azure", methods=["POST"])
@limiter.limit(SCANS)
def scan_azure_endpoint():
    """
    Scan a prompt with Azure AI Content Safety.
    ---
    tags:
      - Benchmark
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [prompt]
          properties:
            prompt:
              type: string
    responses:
      200:
        description: The result of the vendor. Read state first
    """
    return _scan("azure")


@bp.route("/api/scan/llmguard", methods=["POST"])
@limiter.limit(SCANS)
def scan_llmguard_endpoint():
    """
    Scan a prompt with LLM Guard. Never downloads a model.
    ---
    tags:
      - Benchmark
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [prompt]
          properties:
            prompt:
              type: string
    responses:
      200:
        description: The result of the vendor. Read state first
    """
    return _scan("llmguard", needs_setup=False)
