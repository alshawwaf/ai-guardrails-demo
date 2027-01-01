"""OpenAI chat models."""

import logging
import os

import requests

from guardrails.config import LLM_TIMEOUT
from guardrails.providers.base import ProviderError, cached_models, remember_models
from guardrails.settings.store import setting_or_env
from guardrails.textsafe import clean_log_text

NAME = "OpenAI"


def list_models():
    """Model ids of the account, [] without a key or when the list cannot be read."""
    api_key = setting_or_env("OPENAI_API_KEY")
    if not api_key:
        return []
    cached = cached_models("openai")
    if cached:
        return cached
    try:
        response = requests.get(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=2,
        )
        if response.status_code != 200:
            return []
        models = sorted((m["id"] for m in response.json().get("data", [])), reverse=True)
    except Exception as exc:
        logging.error("Error fetching OpenAI models: %s", clean_log_text(exc))
        return []
    return remember_models("openai", models)


def complete(prompt, model=None):
    api_key = setting_or_env("OPENAI_API_KEY")
    if not api_key:
        raise ProviderError("not_configured", "OpenAI API Key not configured.")
    response = requests.post(
        os.getenv("OPENAI_API_URL", "https://api.openai.com/v1/chat/completions"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={
            "model": model or "gpt-4o-mini",
            "messages": [{"role": "user", "content": prompt}],
        },
        timeout=LLM_TIMEOUT,
    )
    if response.status_code == 429:
        raise ProviderError(
            "rate_limited",
            "Error calling OpenAI: too many requests (HTTP 429). The rate limit is "
            "reached, or the OpenAI account needs more credits.",
        )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]
