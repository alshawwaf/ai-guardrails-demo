"""Saved settings in the database. Secrets are encrypted, endpoint URLs are signed."""

import logging
import os

import secure_settings
from guardrails.extensions import db, needs_app_context
from guardrails.models import Settings
from guardrails.settings.registry import INTEGRITY_SETTING_KEYS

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


def setting_or_env(key, default=""):
    """The saved value, else the environment variable of the same name, else the default."""
    return get_setting(key) or os.getenv(key) or default


def _encode_setting(key, value):
    if value and secure_settings.is_secret_key(key):
        return secure_settings.encrypt(value, key)
    if value and key in INTEGRITY_SETTING_KEYS:
        return secure_settings.sign(key, value)
    return value


@needs_app_context
def set_setting(key, value):
    """Write a Settings value. Secret keys are stored AES-256-GCM encrypted (enc:v2)."""
    if value is None:
        return
    value = _encode_setting(key, str(value))
    setting = db.session.get(Settings, key)
    if setting:
        setting.value = value
    else:
        setting = Settings(key=key, value=value)
        db.session.add(setting)
    db.session.commit()
    _DECRYPT_WARNED.discard(key)


@needs_app_context
def delete_setting(key):
    """Remove a saved value so the environment default (if any) applies again."""
    setting = db.session.get(Settings, key)
    if setting is not None:
        db.session.delete(setting)
        db.session.commit()
    _DECRYPT_WARNED.discard(key)
