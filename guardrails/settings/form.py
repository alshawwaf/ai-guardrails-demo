"""The Settings page: what it shows, and which submitted values it accepts."""

import os
from urllib.parse import urlsplit

import secure_settings
from guardrails.guard_client import guard_credentials
from guardrails.settings.registry import (
    HTTPS_ONLY_FIELDS,
    OLLAMA_TIMEOUT_RANGE,
    PLAIN_SETTING_FIELDS,
    SETTING_LABELS,
    URL_SETTING_FIELDS,
)
from guardrails.settings.store import get_setting
from guardrails.textsafe import CONTROL_CHARS


def _secret_env_value(setting_key):
    if setting_key == "DEMO_API_KEY":
        return os.getenv("DEMO_API_KEY") or os.getenv("LAKERA_API_KEY") or ""
    return os.getenv(setting_key) or ""


def secret_setting_status(setting_key):
    """{'configured', 'masked', 'source'} for a secret; never the value itself."""
    saved = get_setting(setting_key)
    if saved:
        return {"configured": True, "masked": secure_settings.mask(saved), "source": "saved"}
    env_value = _secret_env_value(setting_key)
    if env_value:
        return {"configured": True, "masked": secure_settings.mask(env_value), "source": "env"}
    return {"configured": False, "masked": "", "source": ""}


def _clamped_timeout_text(raw):
    """Ollama timeout for the form, clamped to OLLAMA_TIMEOUT_RANGE like at run time."""
    text = (raw or "").strip()
    try:
        seconds = int(text)
    except ValueError:
        return text
    low, high = OLLAMA_TIMEOUT_RANGE
    return str(max(low, min(high, seconds)))


def plain_setting_values():
    """Current non-secret values for the form. The Ollama timeout is clamped to
    the range the form accepts (the value used at run time), so a value saved by
    an older version can never make the hidden field block "Save changes"."""
    values = raw_plain_setting_values()
    values["ollama_timeout"] = _clamped_timeout_text(values["ollama_timeout"])
    return values


def raw_plain_setting_values():
    _, project_id = guard_credentials()
    return {
        "project_id": project_id,
        "azure_openai_endpoint": get_setting("AZURE_OPENAI_ENDPOINT")
        or os.getenv("AZURE_OPENAI_ENDPOINT", ""),
        "azure_openai_deployment": get_setting("AZURE_OPENAI_DEPLOYMENT")
        or os.getenv("AZURE_OPENAI_DEPLOYMENT", "gpt-4o-mini-2024-07-18"),
        # Same display default as before (resolve_ollama_url maps localhost to
        # the ollama-cpu container when that name resolves).
        "ollama_api_url": get_setting("OLLAMA_API_URL")
        or os.getenv("OLLAMA_API_URL", "http://localhost:11434"),
        "ollama_timeout": get_setting("OLLAMA_TIMEOUT") or os.getenv("OLLAMA_TIMEOUT", "120"),
        "azure_cs_endpoint": get_setting("AZURE_CONTENT_SAFETY_ENDPOINT")
        or os.getenv("AZURE_CONTENT_SAFETY_ENDPOINT", ""),
    }


def validate_plain_setting(field, value):
    """Return (clean_value, error). Empty values are allowed (fall back to env)."""
    value = (value or "").strip()
    label = SETTING_LABELS.get(field, field)
    if not value:
        return "", None
    if len(value) > 2048 or CONTROL_CHARS.search(value):
        return None, "%s is too long or contains control characters." % label
    if field in URL_SETTING_FIELDS:
        try:
            parts = urlsplit(value)
            _ = parts.port
        except ValueError:
            return None, "%s is not a valid URL." % label
        if field in HTTPS_ONLY_FIELDS:
            if parts.scheme.lower() != "https" or not parts.hostname:
                return None, (
                    "%s must be an https:// URL (the API key is sent to it)." % label
                )
        elif parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None, "%s must be an http:// or https:// URL." % label
    if field == "ollama_timeout":
        try:
            seconds = int(value)
        except ValueError:
            return None, "Ollama timeout must be a whole number of seconds."
        low, high = OLLAMA_TIMEOUT_RANGE
        if not low <= seconds <= high:
            return None, "Ollama timeout must be between %d and %d seconds." % (low, high)
        value = str(seconds)
    if field in ("project_id", "azure_openai_deployment") and len(value) > 200:
        return None, "%s is too long." % label
    return value, None


def settings_warnings():
    """Notes about current values that are not used (never contains a secret)."""
    warnings = []
    current = raw_plain_setting_values()
    for field, _key in PLAIN_SETTING_FIELDS:
        value = (current.get(field) or "").strip()
        if not value:
            continue
        _clean, error = validate_plain_setting(field, value)
        if error is None:
            continue
        if field == "ollama_timeout" and _clamped_timeout_text(value) != value:
            warnings.append(
                "The Ollama timeout (%s s) is outside %d-%d s; %s s is used."
                % (value, OLLAMA_TIMEOUT_RANGE[0], OLLAMA_TIMEOUT_RANGE[1],
                   _clamped_timeout_text(value))
            )
        elif field in HTTPS_ONLY_FIELDS:
            warnings.append(
                "%s is not an https:// URL, so it is not used. Change it to https://."
                % SETTING_LABELS.get(field, field)
            )
        else:
            warnings.append("%s %s" % (error, "It is kept as is until you change it."))
    return warnings
