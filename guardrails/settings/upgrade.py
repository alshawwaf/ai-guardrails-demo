"""One-time upgrade of settings that older versions saved as plain text."""

import logging
import os

import secure_settings
from guardrails.config import instance_dir
from guardrails.database import scrub_sqlite_free_space
from guardrails.extensions import db
from guardrails.logging_setup import startup_warning
from guardrails.models import Settings
from guardrails.settings.registry import INTEGRITY_SETTING_KEYS
from guardrails.settings.store import refuse_old_formats
from guardrails.textsafe import clean_log_text

# Written once the saved settings have been upgraded (instance dir, next to
# .settings_key). From then on the upgrade never runs again: it cannot tell a
# legacy row from one written into the database later (a plaintext endpoint, an
# enc:v1 value copied out of an old backup), and re-encrypting or re-tagging
# such a row would make it look genuine.
SETTINGS_FORMAT_PATH = os.path.join(instance_dir, ".settings_format")
SETTINGS_FORMAT = "enc:v2 mac:v1"


def _legacy_setting(row):
    """True for a protected row in a format get_setting() no longer accepts."""
    value = row.value
    if not value:
        return False
    if secure_settings.is_secret_key(row.key):
        return not secure_settings.is_bound(value)
    if row.key in INTEGRITY_SETTING_KEYS:
        return not secure_settings.is_signed(value)
    return False


def migrate_plaintext_secrets():
    """Upgrade Settings rows to the current at-rest formats once. Returns how many changed.

    * secret keys: plaintext or enc:v1 -> enc:v2 (AES-256-GCM, the key name as
      associated data);
    * endpoint keys (INTEGRITY_SETTING_KEYS): plaintext -> mac:v1.

    When rows changed, the database file is VACUUMed so the old plaintext does
    not stay in its free pages. Afterwards get_setting() accepts only the
    current formats, and SETTINGS_FORMAT_PATH records that the upgrade ran: on
    later starts rows in an older format are reported and stay ignored. Keys
    that were stored in plaintext should be rotated, and backups taken before
    this start still contain them.
    """
    changed = 0
    plaintext = 0
    if os.path.isfile(SETTINGS_FORMAT_PATH):
        try:
            legacy = [row.key for row in Settings.query.all() if _legacy_setting(row)]
        except Exception as e:
            logging.error("Could not read saved settings: %s", clean_log_text(e, 200))
            legacy = []
        refuse_old_formats()
        if legacy:
            startup_warning(
                "%d saved setting(s) are in an older or unauthenticated format and are "
                "ignored (treated as not set): %s. This install already upgraded its "
                "saved settings (instance/.settings_format), so such values are not "
                "trusted. Re-enter them in Settings. To upgrade a restored pre-upgrade "
                "database instead, delete instance/.settings_format and restart."
                % (len(legacy), ", ".join(sorted(legacy)))
            )
        return 0
    try:
        for row in Settings.query.all():
            value = row.value
            if not value:
                continue
            if secure_settings.is_secret_key(row.key):
                if secure_settings.is_bound(value):
                    continue
                try:
                    clear = secure_settings.decrypt(value)  # enc:v1 or plaintext
                except secure_settings.SettingsCryptoError:
                    continue  # wrong key: left as is, get_setting treats it as unset
                if not secure_settings.is_encrypted(value):
                    plaintext += 1
                row.value = secure_settings.encrypt(clear, row.key)
                changed += 1
            elif row.key in INTEGRITY_SETTING_KEYS and not secure_settings.is_signed(value):
                row.value = secure_settings.sign(row.key, value)
                changed += 1
        if changed:
            db.session.commit()
            logging.info("Upgraded %d saved setting(s) to the current at-rest format", changed)
        refuse_old_formats()
    except Exception as e:
        db.session.rollback()
        logging.error(
            "Could not upgrade saved settings to the current format: %s",
            clean_log_text(e, 200),
        )
        return changed
    try:
        secure_settings.read_or_create_secret_file(SETTINGS_FORMAT_PATH, lambda: SETTINGS_FORMAT)
    except (OSError, secure_settings.SettingsCryptoError) as e:
        startup_warning(
            "Could not write instance/.settings_format (%s): the saved-settings upgrade "
            "will run again at the next start." % clean_log_text(e, 120)
        )
    if changed:
        scrub_sqlite_free_space()
    if plaintext:
        startup_warning(
            "%d API key(s) saved by an older version were stored in plaintext and are "
            "encrypted now. Rotate those keys, and delete database backups made before "
            "this start: they still contain the plaintext values." % plaintext
        )
    return changed
