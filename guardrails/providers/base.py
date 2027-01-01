"""What all model and scan providers share."""

import logging
import os
from urllib.parse import urlsplit

from guardrails.settings.store import get_setting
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
    raw = get_setting(setting_key) or os.getenv(setting_key, "") or ""
    url = https_endpoint(raw)
    if raw.strip() and not url and setting_key not in _INSECURE_ENDPOINT_WARNED:
        _INSECURE_ENDPOINT_WARNED.add(setting_key)
        logging.warning(
            "%s is not an https:// URL and is not used: its API key is only sent over TLS. "
            "Change it on the Settings page.",
            setting_key,
        )
    return url
