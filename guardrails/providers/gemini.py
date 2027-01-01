"""Google Gemini models, through the google-genai SDK."""

import logging

from google import genai

from guardrails.config import LLM_TIMEOUT
from guardrails.providers.base import ProviderError, cached_models, remember_models
from guardrails.settings.store import setting_or_env
from guardrails.textsafe import clean_log_text

NAME = "Gemini"
# The client of the last key, so that not every prompt creates one.
GEMINI_CACHE = {"api_key": None, "model_instance": None}


def gemini_client(api_key):
    """google-genai client with a request timeout (ms) where the SDK supports it."""
    try:
        return genai.Client(api_key=api_key, http_options={"timeout": LLM_TIMEOUT * 1000})
    except Exception:
        return genai.Client(api_key=api_key)


def list_models():
    """Model names, [] without a key or when the list cannot be read."""
    api_key = setting_or_env("GEMINI_API_KEY")
    if not api_key:
        return []
    cached = cached_models("gemini")
    if cached:
        return cached
    try:
        found = gemini_client(api_key).models.list()
        models = sorted({m.name.replace("models/", "") for m in found}, reverse=True)
    except Exception as exc:
        logging.error("Error fetching Gemini models: %s", clean_log_text(exc))
        return []
    return remember_models("gemini", models)


def complete(prompt, model=None):
    api_key = setting_or_env("GEMINI_API_KEY")
    if not api_key:
        raise ProviderError("not_configured", "Gemini API key not configured.")
    if GEMINI_CACHE["api_key"] != api_key or GEMINI_CACHE["model_instance"] is None:
        GEMINI_CACHE["model_instance"] = gemini_client(api_key)
        GEMINI_CACHE["api_key"] = api_key
    model = model or "gemini-2.0-flash"
    if not model.startswith("models/"):
        model = "models/" + model
    client = GEMINI_CACHE["model_instance"]
    return client.models.generate_content(model=model, contents=prompt).text
