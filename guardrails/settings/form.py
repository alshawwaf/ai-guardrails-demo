"""The Settings page: what it shows, and which submitted values it accepts."""

import os
from urllib.parse import urlsplit

import secure_settings
from guardrails.guard_client import guard_credentials
from guardrails.outbound import base_url_problem
from guardrails.settings.registry import (
    AZURE_OPENAI_DEFAULT_DEPLOYMENT,
    HTTPS_ONLY_FIELDS,
    KEYED_ENDPOINT_FIELDS,
    OLLAMA_DEFAULT_URL,
    OLLAMA_TIMEOUT_RANGE,
    PLAIN_SETTING_FIELDS,
    SECRET_SETTING_FIELDS,
    SETTING_LABELS,
    URL_SETTING_FIELDS,
)
from guardrails.settings.store import get_setting, setting_or_env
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
        "azure_openai_endpoint": setting_or_env("AZURE_OPENAI_ENDPOINT"),
        "azure_openai_deployment": setting_or_env("AZURE_OPENAI_DEPLOYMENT", AZURE_OPENAI_DEFAULT_DEPLOYMENT),
        "ollama_api_url": setting_or_env("OLLAMA_API_URL", OLLAMA_DEFAULT_URL),
        "ollama_timeout": setting_or_env("OLLAMA_TIMEOUT", "120"),
        "azure_cs_endpoint": setting_or_env("AZURE_CONTENT_SAFETY_ENDPOINT"),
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
        problem = base_url_problem(value, has_key=field in HTTPS_ONLY_FIELDS)
        if problem:
            return None, "%s cannot be used: %s." % (label, problem)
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


def read_secret_fields(form):
    """(keys to remove, {key: new value}, errors) from a submitted Settings form.

    A blank secret field keeps the saved value; "clear_<field>" removes it.
    """
    cleared, updates, errors = [], {}, []
    for field, key in SECRET_SETTING_FIELDS:
        if form.get("clear_" + field):
            cleared.append(key)
            continue
        submitted = (form.get(field) or "").strip()
        if len(submitted) > 4096 or CONTROL_CHARS.search(submitted):
            errors.append(
                "%s is too long or contains control characters." % SETTING_LABELS.get(field, field)
            )
        elif submitted:
            updates[key] = submitted
    return cleared, updates, errors


def moved_key_errors(form, updates):
    """Refuse a new server for a key that the same form does not enter again.

    Without this, anybody who is signed in could send a saved key, which the page never
    shows, to a server of their own.
    """
    errors = []
    for field, endpoint_key, secret_field, secret_key in KEYED_ENDPOINT_FIELDS:
        removes_key = bool(form.get("clear_" + secret_field))
        types_key = bool((form.get(secret_field) or "").strip()) and not removes_key
        from_environment = os.getenv(endpoint_key) or ""
        target = updates.get(endpoint_key, get_setting(endpoint_key)) or from_environment
        saved_key = get_setting(secret_key)
        kept_key = (None if removes_key else saved_key) or _secret_env_value(secret_key)
        if types_key or not target or not kept_key:
            continue
        if _server(target) == _server(from_environment):
            continue  # the operator of this server chose both
        moved = _server(target) != _server(setting_or_env(endpoint_key))
        # Removing the saved key brings back the one from the environment.
        if moved or (removes_key and saved_key):
            errors.append(
                "%s names another server than the saved key was entered for. Enter the %s "
                "again to use it there." % (SETTING_LABELS[field], SETTING_LABELS[secret_field]))
    return errors


def _server(url):
    """(host, port) of an https address, None when it cannot be read."""
    try:
        parts = urlsplit(url.strip())
        return ((parts.hostname or "").rstrip("."), parts.port or 443) if parts.hostname else None
    except ValueError:
        return None


def read_plain_fields(form):
    """({key: new value}, values to show again, errors) from a submitted Settings form.

    Only changed values are saved: the form also shows values of the environment and
    defaults, and saving those would hide every later change of the environment. Blank
    means "use the environment". A field submitted unchanged is never a reason to refuse
    the save, also when an older version saved something that is not valid any more.
    """
    updates, errors = {}, []
    form_values = plain_setting_values()  # what the form showed (timeout clamped)
    raw_values = raw_plain_setting_values()
    shown_again = dict(form_values)
    for field, key in PLAIN_SETTING_FIELDS:
        if field not in form:
            continue
        submitted = (form.get(field) or "").strip()
        shown_again[field] = submitted
        if submitted == (raw_values.get(field) or "").strip():
            continue
        if submitted == form_values.get(field) and not get_setting(key):
            continue  # an environment value, shown within the allowed range
        clean, error = validate_plain_setting(field, submitted)
        if error is None:
            updates[key] = clean
        else:
            errors.append(error)
    return updates, shown_again, errors
