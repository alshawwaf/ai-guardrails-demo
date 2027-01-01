"""The model providers a prompt can be sent to, and the one used when none is named."""

from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai
from guardrails.settings.registry import BY_KEY
from guardrails.settings.store import setting_value

# model_provider value -> module with the contract described in base.py
MODEL_PROVIDERS = {
    "openai": openai,
    "azure": azure_openai,
    "gemini": gemini,
    "anthropic": anthropic,
    "ollama": ollama,
}


def default_provider():
    """DEFAULT_LLM_PROVIDER. A name that does not exist is not used; Settings says so."""
    chosen = setting_value("DEFAULT_LLM_PROVIDER").strip().lower()
    return chosen if chosen in MODEL_PROVIDERS else BY_KEY["DEFAULT_LLM_PROVIDER"].default


def default_model(provider):
    """The model for a run that names only the provider, or nothing at all.

    DEFAULT_LLM_MODEL belongs to the default provider. Azure has no choice of models:
    the deployment decides.
    """
    chosen = setting_value("DEFAULT_LLM_MODEL").strip()
    if chosen and provider == default_provider() and provider != "azure":
        return chosen
    return MODEL_PROVIDERS[provider].default_model()
