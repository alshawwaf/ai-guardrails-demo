"""Saved settings in the database. Secrets are encrypted, endpoint URLs are signed."""

import logging
import os

import secure_settings
from guardrails.extensions import db, needs_app_context
from guardrails.models import Settings
from guardrails.settings.registry import BY_KEY, INTEGRITY_SETTING_KEYS

_DECRYPT_WARNED = set()

# False until migrate_plaintext_secrets() has upgraded every row. From then on,
# secret rows must be enc:v2 (bound to their name) and endpoint rows mac:v1:
# plaintext, enc:v1 or untagged values are ignored (treated as not set), so a
# value copied into the database from another row or an old backup is not used.
_SETTINGS_STRICT = False


def refuse_old_formats():
    """Accept only the current formats from now on (see _SETTINGS_STRICT)."""
    global _SETTINGS_STRICT
    _SETTINGS_STRICT = True


def _protected_setting(key):
    return secure_settings.is_secret_key(key) or key in INTEGRITY_SETTING_KEYS


def _decode_setting(key, value):
    """Stored value -> usable value. Raises SettingsCryptoError when it must not be used."""
    if not value:
        return value
    if secure_settings.is_bound(value):
        return secure_settings.decrypt(value, key, allow_v1=False)
    if key in INTEGRITY_SETTING_KEYS and secure_settings.is_signed(value):
        return secure_settings.verify(key, value)
    if secure_settings.is_encrypted(value) or _protected_setting(key):
        if _SETTINGS_STRICT:
            raise secure_settings.SettingsIntegrityError(
                "stored in an old or unauthenticated format"
            )
        return secure_settings.decrypt(value)  # enc:v1, or plaintext before migration
    return value


@needs_app_context
def get_setting(key, default=None):
    """Read a Settings value; secret values are decrypted transparently.

    Works outside a request (background threads) by pushing an app context.
    A value that cannot be decrypted or authenticated (key changed, value
    copied from another row, written outside the app) is treated as unset.
    """
    setting = db.session.get(Settings, key)
    if not setting:
        return default
    try:
        return _decode_setting(key, setting.value)
    except secure_settings.SettingsCryptoError:
        if key not in _DECRYPT_WARNED:
            _DECRYPT_WARNED.add(key)
            logging.warning(
                "Saved setting %s could not be decrypted or authenticated with the "
                "current settings key; treating it as not set. Re-enter it in Settings.",
                key,
            )
        return default


def environment_value(key):
    """The value without a saved one: the environment, else the default of the table."""
    setting = BY_KEY[key]
    for name in setting.environment_names:
        value = (os.getenv(name) or "").strip()
        if value:
            return value
    return setting.default


def setting_value(key):
    """The value in use: saved, else from the environment, else the default."""
    return get_setting(key) or environment_value(key)


def setting_source(key):
    """Where setting_value() comes from: "saved", "env", "default", or "" without a value."""
    if get_setting(key):
        return "saved"
    if any((os.getenv(name) or "").strip() for name in BY_KEY[key].environment_names):
        return "env"
    return "default" if BY_KEY[key].default else ""


def _encode_setting(key, value):
    if value and secure_settings.is_secret_key(key):
        return secure_settings.encrypt(value, key)
    if value and key in INTEGRITY_SETTING_KEYS:
        return secure_settings.sign(key, value)
    return value


@needs_app_context
def save_settings(changes):
    """Write several settings ({key: value}) in one transaction: all of them or none.

    None removes the saved value, so the environment or the default applies again.
    """
    try:
        for key, value in changes.items():
            _write(key, value)
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    _DECRYPT_WARNED.difference_update(changes)


def _write(key, value):
    row = db.session.get(Settings, key)
    if value is None:
        if row is not None:
            db.session.delete(row)
        return
    encoded = _encode_setting(key, str(value))
    if row is None:
        db.session.add(Settings(key=key, value=encoded))
    else:
        row.value = encoded


def set_setting(key, value):
    """Write one setting. Secrets are stored AES-256-GCM encrypted (enc:v2)."""
    if value is not None:
        save_settings({key: value})


def delete_setting(key):
    """Remove a saved value, so the environment or the default applies again."""
    save_settings({key: None})
