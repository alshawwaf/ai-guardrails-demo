"""The model providers a prompt can be sent to, and the one used when none is named."""

from guardrails.last_contact import Contact, remember
from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai
from guardrails.providers.base import ProviderError
from guardrails.settings.registry import BY_KEY, PROVIDER_SETTINGS
from guardrails.settings.store import setting_value

# model_provider value -> module with the contract described in base.py
MODEL_PROVIDERS = {
    "openai": openai,
    "azure": azure_openai,
    "gemini": gemini,
    "anthropic": anthropic,
    "ollama": ollama,
}

# The server answered, and only this one prompt got no reply.
_STILL_REACHED = ("refused", "empty_reply")


def ask(provider, messages, model=None, tools=None):
    """A ChatResult, or ProviderError. Remembers how it went for the readiness check."""
    try:
        result = MODEL_PROVIDERS[provider].complete(messages, model, tools)
    except ProviderError as exc:
        remember(provider, provider_settings(provider), Contact(
            exc.code in _STILL_REACHED, exc.message, exc.code,
            exc.exchange.ms if exc.exchange else None, {"model": model}))
        raise
    remember(provider, provider_settings(provider), Contact(
        True, "%s answered with the model %s." % (MODEL_PROVIDERS[provider].NAME, result.model or model),
        ms=result.exchange.ms,
        details={"model": result.model}))
    return result


def provider_settings(provider):
    """The values that decide which server and account answer."""
    return [setting_value(key) for key in PROVIDER_SETTINGS[provider]]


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
