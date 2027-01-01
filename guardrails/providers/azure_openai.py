"""Azure OpenAI: one deployment, named in the settings."""

from urllib.parse import quote

import requests

from guardrails.config import LLM_TIMEOUT
from guardrails.providers.base import ProviderError, keyed_endpoint
from guardrails.settings.store import setting_or_env

NAME = "Azure OpenAI"


def has_key_and_endpoint():
    return bool(setting_or_env("AZURE_OPENAI_API_KEY") and keyed_endpoint("AZURE_OPENAI_ENDPOINT"))


def is_configured():
    return has_key_and_endpoint() and bool(setting_or_env("AZURE_OPENAI_DEPLOYMENT"))


def complete(prompt, model=None):
    """The deployment decides which model answers, so ``model`` is not used."""
    if not is_configured():
        raise ProviderError("not_configured", "Azure OpenAI not configured.")
    deployment = quote(setting_or_env("AZURE_OPENAI_DEPLOYMENT").strip(), safe="")
    response = requests.post(
        "%s/openai/deployments/%s/chat/completions?api-version=2024-02-15-preview"
        % (keyed_endpoint("AZURE_OPENAI_ENDPOINT"), deployment),
        headers={
            "api-key": setting_or_env("AZURE_OPENAI_API_KEY"),
            "Content-Type": "application/json",
        },
        json={"messages": [{"role": "user", "content": prompt}]},
        timeout=LLM_TIMEOUT,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]
