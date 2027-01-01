"""The two keys made at the first start: for sessions and for saved settings."""

import logging
import os

import secure_settings
from guardrails.config import (
    MIN_SECRET_KEY_LENGTH,
    instance_dir,
    resolve_secret_key,
    secret_key_problem,
)
from guardrails.logging_setup import startup_warning


def session_key():
    """The key that signs sessions. Says in the log where it comes from."""
    env_value = (os.getenv("FLASK_SECRET_KEY") or "").strip()
    key, source = resolve_secret_key(env_value, instance_dir)
    problem = secret_key_problem(env_value)
    if problem == "placeholder":
        startup_warning("FLASK_SECRET_KEY is set to a published placeholder value and was ignored.")
    elif problem == "short":
        startup_warning(
            "FLASK_SECRET_KEY is shorter than %d characters and was ignored (a short key "
            "lets anyone forge a sign-in). Generate one with: "
            "python -c \"import secrets; print(secrets.token_hex(32))\"" % MIN_SECRET_KEY_LENGTH
        )
    if source == "generated":
        startup_warning(
            "FLASK_SECRET_KEY is %s: generated instance/.flask_secret (mode 0600). "
            "Set FLASK_SECRET_KEY in .env to keep sessions valid across hosts."
            % ("not set" if problem == "unset" else "not usable")
        )
    elif source == "ephemeral":
        startup_warning(
            "FLASK_SECRET_KEY is not set and instance/.flask_secret could not be written: "
            "using a random per-process session key (sign-ins end on restart). "
            "Set FLASK_SECRET_KEY."
        )
    elif source == "file":
        logging.info("Using the session key from instance/.flask_secret")
    return key


def prepare_settings_key():
    """Fail fast on a malformed SETTINGS_ENCRYPTION_KEY, and report a generated key."""
    secure_settings.ensure_key()
    if secure_settings.key_source() == "generated":
        startup_warning(
            "SETTINGS_ENCRYPTION_KEY is not set: generated instance/.settings_key (mode 0600). "
            "Back it up; saved API keys cannot be decrypted without it."
        )
