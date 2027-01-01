"""The one admin account, and what has to end when it signs out."""

import hmac
import logging
import os
import threading
import time

from flask import current_app
from flask_login import UserMixin
from werkzeug.security import check_password_hash

from guardrails.config import PLACEHOLDER_PASSWORDS
from guardrails.extensions import login_manager
from guardrails.textsafe import clean_log_text


class User(UserMixin):
    def __init__(self, id):
        self.id = id
        self.email = os.getenv("DEFAULT_ADMIN_EMAIL")

    def get_id(self):
        return self.id


@login_manager.user_loader
def load_user(user_id):
    if user_id == "admin":
        return User(id="admin")
    return None


LOGIN_NOT_CONFIGURED_MSG = (
    "Set DEFAULT_ADMIN_PASSWORD (or DEFAULT_ADMIN_PASSWORD_HASH) in .env before signing in."
)
LOGIN_NO_EMAIL_MSG = "Set DEFAULT_ADMIN_EMAIL in .env before signing in."


def _env_unquoted(name):
    """Env value with one pair of matching surrounding quotes removed.

    docker compose strips the quotes from NAME='value' in .env, but
    `docker run --env-file` (scripts/lab_run_web.sh) keeps them, which would
    turn a quoted password hash or password into a different value.
    """
    value = os.getenv(name) or ""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1]
    return value


def admin_login_config():
    """(email, password_hash, password, problem). problem is None when sign-in can work."""
    email = _env_unquoted("DEFAULT_ADMIN_EMAIL").strip()
    pw_hash = _env_unquoted("DEFAULT_ADMIN_PASSWORD_HASH").strip()
    password = _env_unquoted("DEFAULT_ADMIN_PASSWORD")
    if not email:
        return email, pw_hash, password, LOGIN_NO_EMAIL_MSG
    if not pw_hash and (not password or password in PLACEHOLDER_PASSWORDS):
        return email, pw_hash, password, LOGIN_NOT_CONFIGURED_MSG
    return email, pw_hash, password, None


def password_matches(submitted, pw_hash, password):
    if pw_hash:
        try:
            return bool(check_password_hash(pw_hash, submitted))
        except (ValueError, TypeError):
            logging.warning("DEFAULT_ADMIN_PASSWORD_HASH is not a valid werkzeug hash")
            return False
    return hmac.compare_digest(
        submitted.encode("utf-8"), password.encode("utf-8")
    )


# Gateway Mode keeps one engine Session (logged in to the Management API, with
# the keys in memory) per (user id, session["gw_sid"]). Signing out ends it and
# signing in starts from a fresh Flask session, so the next person to sign in
# on the same browser never inherits it. A running job (install, rollback) is
# not cut off: the Session is closed as soon as the job ends.
GATEWAY_EXTENSION = "gateway_mode"
GATEWAY_SESSION_KEY = "gw_sid"
SIGNOUT_POLL_SECONDS = 1.0
SIGNOUT_MAX_WAIT_SECONDS = 6 * 60 * 60


def end_gateway_session(user_id, gw_sid, reason="sign-out"):
    """Close the Gateway Mode engine Session of (user_id, gw_sid).

    Returns "dropped", "deferred" (a job is running; closed when it ends),
    or "none" (nothing to close). Never raises.
    """
    ctx = current_app.extensions.get(GATEWAY_EXTENSION)
    if ctx is None or not isinstance(gw_sid, str) or not gw_sid or user_id is None:
        return "none"
    owner = (str(user_id), gw_sid)

    def busy():
        try:
            return bool(ctx.jobs.is_busy(owner))
        except Exception:  # a broken probe must not cut off a running install
            return True

    def drop():
        try:
            return bool(ctx.store.drop(owner, reason=reason))
        except Exception as exc:
            logging.warning(
                "Could not close the Gateway Mode session at sign-out: %s",
                clean_log_text(exc, 200),
            )
            return False

    if not busy():
        return "dropped" if drop() else "none"

    def wait_then_drop():
        deadline = time.monotonic() + SIGNOUT_MAX_WAIT_SECONDS
        while busy() and time.monotonic() < deadline:
            time.sleep(SIGNOUT_POLL_SECONDS)
        drop()

    threading.Thread(target=wait_then_drop, name="aiguard-signout", daemon=True).start()
    logging.info("Sign-out: the Gateway Mode session closes when its running job ends")
    return "deferred"
