"""Which model providers can be used, and which models they offer."""

from flask import Blueprint, jsonify, request

from guardrails.api.helpers import ApiError, as_bool
from guardrails.limits import MODEL_LISTS, limiter
from guardrails.providers.model_lists import read_model_lists
from guardrails.providers.registry import MODEL_PROVIDERS, default_model, default_provider

bp = Blueprint("api_providers", __name__)


@bp.route("/api/providers", methods=["GET"])
def get_providers():
    """
    Get the model providers and whether each one is set up. Calls no other server.
    ---
    tags:
      - Providers
    responses:
      200:
        description: >
          default is the provider and model of a run that names none. configured means that
          the key and address are there; nobody has tried them
    """
    chosen = default_provider()
    return jsonify({
        "default": {"provider": chosen, "model": default_model(chosen)},
        "providers": [
            {
                "id": name,
                "name": provider.NAME,
                "configured": provider.is_configured(),
                "needs_key": name != "ollama",
                "default_model": default_model(name),
            }
            for name, provider in MODEL_PROVIDERS.items()
        ],
    })


@bp.route("/api/providers/models", methods=["GET"])
@limiter.limit(MODEL_LISTS)
def get_models():
    """
    Get the models of the providers. The lists are read at the same time and cached.
    ---
    tags:
      - Providers
    parameters:
      - name: provider
        in: query
        type: string
        description: Only this provider, such as ollama
      - name: refresh
        in: query
        type: boolean
        description: Ask the servers again instead of using a cached answer
    responses:
      200:
        description: >
          For each provider state (ready, failed or not_configured), models, and error with a
          code and a message
      400:
        description: The provider does not exist
    """
    wanted = request.args.get("provider", "").strip()
    if wanted and wanted not in MODEL_PROVIDERS:
        raise ApiError("provider must be one of %s" % ", ".join(MODEL_PROVIDERS))
    providers = [wanted] if wanted else list(MODEL_PROVIDERS)
    return jsonify(read_model_lists(providers, refresh=as_bool(request.args.get("refresh", ""))))
