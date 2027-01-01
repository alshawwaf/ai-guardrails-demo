"""The Settings page: what it shows, and which submitted values it accepts."""

from dataclasses import dataclass
from urllib.parse import urlsplit

import secure_settings
from guardrails.outbound import base_url_problem
from guardrails.settings.registry import (
    BY_KEY,
    HTTP_URL,
    HTTPS_URL,
    INTEGRITY_SETTING_KEYS,
    OLLAMA_TIMEOUT_RANGE,
    PLAIN_SETTINGS,
    PROVIDER,
    PROVIDER_IDS,
    SECONDS,
    SECRET_SETTINGS,
    SETTINGS,
)
from guardrails.settings.store import (
    environment_value,
    get_setting,
    setting_source,
    setting_value,
)
from guardrails.textsafe import CONTROL_CHARS

SECRET_MAX_LENGTH = 4096


# -- What the page shows ----------------------------------------------------------


def secret_setting_status(key):
    """{'configured', 'masked', 'source'} for a secret; never the value itself."""
    value = setting_value(key)
    return {
        "configured": bool(value),
        "masked": secure_settings.mask(value) if value else "",
        "source": setting_source(key),
    }


def settings_status():
    """One entry per setting, for /api/settings. A secret only shows its masked hint."""
    entries = []
    for setting in SETTINGS:
        entry = {"key": setting.key, "field": setting.field, "label": setting.label}
        if setting in SECRET_SETTINGS:
            entry.update(secret=True, **secret_setting_status(setting.key))
        else:
            value = setting_value(setting.key)
            entry.update(secret=False, configured=bool(value), value=value,
                         source=setting_source(setting.key))
        entries.append(entry)
    return entries


def _shown(setting, value):
    """The value as the form shows it. A number of seconds is moved into the allowed
    range, which is what the app uses too, so a value saved by an older version can
    never make a hidden field block "Save changes"."""
    value = value.strip()
    if setting.kind != SECONDS:
        return value
    try:
        seconds = int(value)
    except ValueError:
        return value
    low, high = OLLAMA_TIMEOUT_RANGE
    return str(max(low, min(high, seconds)))


def plain_setting_values():
    """Field -> current value of everything that is not a secret."""
    return {s.field: _shown(s, setting_value(s.key)) for s in PLAIN_SETTINGS}


def settings_warnings():
    """Notes about current values that are not used (never contains a secret)."""
    warnings = []
    for setting in PLAIN_SETTINGS:
        value = setting_value(setting.key).strip()
        _clean, error = validate_plain_setting(setting, value)
        if error is None:
            continue
        shown = _shown(setting, value)
        if shown != value:
            warnings.append("The %s (%s s) is outside %d-%d s; %s s is used."
                            % (setting.label, value, *OLLAMA_TIMEOUT_RANGE, shown))
        elif setting.kind == HTTPS_URL:
            warnings.append("%s is not an https:// URL, so it is not used. Change it to https://."
                            % setting.label)
        else:
            warnings.append("%s It is kept as is until you change it." % error)
    return warnings


# -- Checks -----------------------------------------------------------------------


def validate_plain_setting(setting, value):
    """Return (clean value, error). An empty value is fine: the environment applies."""
    value = (value or "").strip()
    if not value:
        return "", None
    if len(value) > setting.max_length or CONTROL_CHARS.search(value):
        return None, "%s is too long or contains control characters." % setting.label
    check = _CHECKS.get(setting.kind)
    return check(setting, value) if check else (value, None)


def _check_url(setting, value):
    keyed = setting.kind == HTTPS_URL
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return None, "%s is not a valid URL." % setting.label
    scheme = parts.scheme.lower()
    if keyed and (scheme != "https" or not parts.hostname):
        return None, "%s must be an https:// URL (the API key is sent to it)." % setting.label
    if scheme not in ("http", "https") or not parts.hostname:
        return None, "%s must be an http:// or https:// URL." % setting.label
    problem = base_url_problem(value, has_key=keyed)
    if problem:
        return None, "%s cannot be used: %s." % (setting.label, problem)
    return value, None


def _check_seconds(setting, value):
    try:
        seconds = int(value)
    except ValueError:
        return None, "%s must be a whole number of seconds." % setting.label
    low, high = OLLAMA_TIMEOUT_RANGE
    if not low <= seconds <= high:
        return None, "%s must be between %d and %d seconds." % (setting.label, low, high)
    return str(seconds), None


def _check_provider(setting, value):
    if value.lower() not in PROVIDER_IDS:
        return None, "%s must be one of %s." % (setting.label, ", ".join(PROVIDER_IDS))
    return value.lower(), None


_CHECKS = {HTTPS_URL: _check_url, HTTP_URL: _check_url, SECONDS: _check_seconds,
           PROVIDER: _check_provider}


# -- A submitted form --------------------------------------------------------------


@dataclass
class SubmittedForm:
    """``changes`` goes to save_settings(). ``values`` are the texts to show again.
    ``errors`` are (field, text), so that the page can mark the field."""

    changes: dict
    values: dict
    errors: list


def read_form(form):
    """Check a submitted form. Nothing may be saved when there are errors.

    Only changed values are in ``changes``: the form also shows values of the
    environment and defaults, and saving those would hide every later change of the
    environment.
    """
    secrets, secret_errors = _read_secrets(form)
    plain, values, plain_errors = _read_plain(form)
    errors = secret_errors + plain_errors
    errors += _moved_key_errors({**secrets, **plain})
    return SubmittedForm({**secrets, **plain}, values, errors)


def changes_for_audit(changes):
    """The names of the changed settings, and the server an address now names. No values."""
    parts = []
    for key, value in changes.items():
        setting = BY_KEY[key]
        text = setting.label + (" removed" if value is None else " changed")
        if value and setting.kind in (HTTP_URL, HTTPS_URL):
            text += " to %s" % urlsplit(value).netloc
        parts.append(text)
    return ", ".join(parts)


def _read_secrets(form):
    """A blank field keeps the saved secret; "clear_<field>" removes it."""
    changes, errors = {}, []
    for setting in SECRET_SETTINGS:
        typed = (form.get(setting.field) or "").strip()
        remove = bool(form.get("clear_" + setting.field))
        if typed and remove:
            errors.append((setting.field, "%s: enter a new key or remove the saved one, not both."
                           % setting.label))
        elif remove:
            changes[setting.key] = None
        elif len(typed) > SECRET_MAX_LENGTH or CONTROL_CHARS.search(typed):
            errors.append((setting.field, "%s is too long or contains control characters."
                           % setting.label))
        elif typed:
            changes[setting.key] = typed
    return changes, errors


def _read_plain(form):
    """A field submitted unchanged is never a reason to refuse the save, also when an
    older version saved something that is not valid any more."""
    changes, errors = {}, []
    values = plain_setting_values()
    for setting in PLAIN_SETTINGS:
        if setting.field not in form:
            continue
        shown_before = values[setting.field]
        typed = values[setting.field] = (form.get(setting.field) or "").strip()
        if typed == setting_value(setting.key).strip():
            continue
        if typed == shown_before and not get_setting(setting.key):
            continue  # an environment value, shown within the allowed range
        clean, error = validate_plain_setting(setting, typed)
        if error:
            errors.append((setting.field, error))
        else:
            # Blank, or the value that applies anyway: nothing of its own to save.
            own = clean and clean != environment_value(setting.key)
            changes[setting.key] = clean if own else None
    return changes, values, errors


_SAVED_KEY_STAYS = ("%s names another server than the saved key was entered for. Enter the %s "
                    "again to use it there.")
_ENVIRONMENT_KEY_STAYS = ("%s cannot be used with the %s from the environment of the server. Enter "
                          "the key here too, or set the address in the environment.")


def _moved_key_errors(changes):
    """Refuse a new server for a key that the same form does not enter again.

    Without this, anybody who is signed in could send a saved key, which the page never
    shows, to a server of their own.
    """
    errors = []
    for address_key in sorted(INTEGRITY_SETTING_KEYS):
        address = BY_KEY[address_key]
        secret = BY_KEY[address.sends_key]
        from_environment = environment_value(address_key)
        saved = changes[address_key] if address_key in changes else get_setting(address_key)
        target = saved or from_environment
        types_key = bool(changes.get(secret.key))
        removes_key = secret.key in changes and not types_key
        saved_secret = get_setting(secret.key)
        kept = (None if removes_key else saved_secret) or environment_value(secret.key)
        if types_key or not target or not kept:
            continue
        if _server(target) == _server(from_environment):
            continue  # the operator of this server chose both
        moved = _server(target) != _server(setting_value(address_key))
        # Removing the saved key brings back the one from the environment.
        if moved or (removes_key and saved_secret):
            own_key = saved_secret and not removes_key
            errors.append((secret.field,
                           (_SAVED_KEY_STAYS if own_key else _ENVIRONMENT_KEY_STAYS)
                           % (address.label, secret.label)))
    return errors


def _server(url):
    """(host, port) of an https address, None when it cannot be read."""
    try:
        parts = urlsplit(url.strip())
        return ((parts.hostname or "").rstrip("."), parts.port or 443) if parts.hostname else None
    except ValueError:
        return None
