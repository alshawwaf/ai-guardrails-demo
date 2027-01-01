"""What all model and scan providers share."""

import logging
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from guardrails.settings.store import setting_or_env
from guardrails.textsafe import CONTROL_CHARS

# Endpoints that receive an API key in a header (Azure OpenAI "api-key",
# Content Safety "Ocp-Apim-Subscription-Key"): https only, so the key never
# crosses the network in cleartext. Ollama (no key) may use http.
_INSECURE_ENDPOINT_WARNED = set()


def https_endpoint(value):
    """The URL without a trailing '/' when it is https:// with a host name, else ''."""
    value = (value or "").strip()
    if not value or CONTROL_CHARS.search(value):
        return ""
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return ""
    if parts.scheme.lower() != "https" or not parts.hostname:
        return ""
    return value.rstrip("/")


def keyed_endpoint(setting_key):
    """Saved (or env) endpoint for a keyed Azure service; '' unless it is https://.

    Enforced where the key is used, so values saved by older versions or set in
    the environment are refused too (the Settings form refuses http:// as well).
    """
    raw = setting_or_env(setting_key)
    url = https_endpoint(raw)
    if raw.strip() and not url and setting_key not in _INSECURE_ENDPOINT_WARNED:
        _INSECURE_ENDPOINT_WARNED.add(setting_key)
        logging.warning(
            "%s is not an https:// URL and is not used: its API key is only sent over TLS. "
            "Change it on the Settings page.",
            setting_key,
        )
    return url


class ProviderError(Exception):
    """A model call that gave no usable reply.

    ``code`` is not_configured, rate_limited, call_failed or empty_reply. The
    error travels separately from reply text, so nothing has to guess from the
    wording whether a model answered.
    """

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


# provider -> (model names, time they were read). Pages ask for the lists on every load.
MODEL_CACHE = {}
MODEL_LIST_LIFETIME = timedelta(hours=1)


def cached_models(provider):
    """The model list read within the last hour, else None."""
    models, read_at = MODEL_CACHE.get(provider, (None, None))
    if models and datetime.now() - read_at < MODEL_LIST_LIFETIME:
        return models
    return None


def remember_models(provider, models):
    MODEL_CACHE[provider] = (models, datetime.now())
    return models


def forget_models(*providers):
    """Read these lists again next time, because a key or an address changed."""
    for provider in providers:
        MODEL_CACHE.pop(provider, None)
