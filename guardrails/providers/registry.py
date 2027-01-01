"""The model providers a prompt can be sent to."""

from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai
from guardrails.providers.base import ProviderError
from guardrails.textsafe import clean_log_text

# model_provider value -> module with NAME and complete(prompt, model)
MODEL_PROVIDERS = {
    "azure": azure_openai,
    "gemini": gemini,
    "ollama": ollama,
    "anthropic": anthropic,
    "openai": openai,
}


def ask_model(provider, prompt, model=None):
    """The model's reply (never empty). Raises ProviderError when there is none."""
    chosen = MODEL_PROVIDERS[provider]
    try:
        reply = chosen.complete(prompt, model)
    except ProviderError:
        raise
    except Exception as exc:
        raise ProviderError(
            "call_failed", "Error calling %s: %s" % (chosen.NAME, clean_log_text(exc))
        ) from exc
    if not isinstance(reply, str) or not reply.strip():
        raise ProviderError("empty_reply", "%s returned no text." % chosen.NAME)
    return reply
