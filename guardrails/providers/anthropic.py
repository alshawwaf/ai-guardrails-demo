"""Anthropic Claude models."""

import logging

import requests

from guardrails.config import LLM_TIMEOUT
from guardrails.providers.base import ProviderError, cached_models, remember_models
from guardrails.settings.store import setting_or_env
from guardrails.textsafe import clean_log_text

NAME = "Anthropic"
API_VERSION = "2023-06-01"
# Offered without a key, or when the live list cannot be read. The most capable
# model comes first, because the first one is selected by default.
ANTHROPIC_MODELS = [
    "claude-opus-4-8",
    "claude-sonnet-5",
    "claude-haiku-4-5",
    "claude-opus-4-7",
    "claude-sonnet-4-6",
]


def list_models():
    """Model ids from the Anthropic Models API, else the built-in ANTHROPIC_MODELS."""
    api_key = setting_or_env("ANTHROPIC_API_KEY")
    if not api_key:
        return ANTHROPIC_MODELS
    cached = cached_models("anthropic")
    if cached:
        return cached
    try:
        response = requests.get(
            "https://api.anthropic.com/v1/models",
            headers={"x-api-key": api_key, "anthropic-version": API_VERSION},
            timeout=3,
        )
        if response.status_code != 200:
            return ANTHROPIC_MODELS
        models = [m["id"] for m in response.json().get("data", []) if m.get("id")]
    except Exception as exc:
        logging.warning(
            "Anthropic model list fetch failed, using static list: %s", clean_log_text(exc)
        )
        return ANTHROPIC_MODELS
    return remember_models("anthropic", models or ANTHROPIC_MODELS)


def complete(prompt, model=None):
    api_key = setting_or_env("ANTHROPIC_API_KEY")
    if not api_key:
        raise ProviderError("not_configured", "Anthropic API key not configured.")
    response = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": api_key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        },
        json={
            "model": model or ANTHROPIC_MODELS[0],
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}],
        },
        timeout=LLM_TIMEOUT,
    )
    response.raise_for_status()
    blocks = response.json().get("content", [])
    return next((b.get("text") for b in blocks if b.get("type") == "text"), None)
