"""Who is signed in, kept in the database.

The session cookie only carries a random token. The database knows a hash of it, so a
sign-in ends for good when somebody signs out, when nothing happened for a while, when it
gets too old, or when the admin account changes. A copy of the cookie is then worthless.
"""

import hashlib
import hmac
import logging
import secrets
import time

from flask import current_app, flash, session
from sqlalchemy.exc import SQLAlchemyError

from guardrails.extensions import db
from guardrails.models import SignIn
from guardrails.security.audit import audit
from guardrails.textsafe import clean_log_text

SESSION_TOKEN = "sign_in"  # its name in the session cookie
# The time of the last request is saved once a minute, not with every request.
SAVE_LAST_SEEN_SECONDS = 60


def start_sign_in(account):
    """Remember this browser. ``account`` is what sign_in_is_valid() compares later."""
    _delete_old_ones()
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    db.session.add(SignIn(id=_hash(token), credentials=_fingerprint(account),
                          created_at=now, last_seen=now))
    db.session.commit()
    session[SESSION_TOKEN] = token


def current_sign_in_id():
    """The id of the sign-in this browser claims to have, or None."""
    token = session.get(SESSION_TOKEN)
    return _hash(token) if isinstance(token, str) and token else None


def sign_in_is_valid(account):
    """True while this browser is signed in. Ends the sign-in when its time is up."""
    sign_in_id = current_sign_in_id()
    record = db.session.get(SignIn, sign_in_id) if sign_in_id else None
    if record is None:
        return False
    reason = _reason_to_end(record, account)
    if reason:
        db.session.delete(record)
        db.session.commit()
        audit("Signed out by the app", reason)
        flash("You were signed out: %s. Sign in again." % reason, "info")
        return False
    _save_last_seen(record)
    return True


def end_sign_in():
    """Forget the sign-in of this browser, also for every copy of its cookie."""
    sign_in_id = current_sign_in_id()
    if sign_in_id:
        db.session.execute(db.delete(SignIn).where(SignIn.id == sign_in_id))
        db.session.commit()


def _reason_to_end(record, account):
    now = time.time()
    if not hmac.compare_digest(record.credentials, _fingerprint(account)):
        return "the administrator account was changed"
    if now - record.last_seen > _idle_seconds():
        return "nothing happened for %s" % _duration(_idle_seconds())
    if now - record.created_at > _longest_seconds():
        return "a sign-in lasts at most %s" % _duration(_longest_seconds())
    return None


def _idle_seconds():
    return current_app.config["SESSION_IDLE_MINUTES"] * 60


def _longest_seconds():
    return current_app.config["SESSION_MAX_HOURS"] * 3600


def _duration(seconds):
    if seconds % 3600:
        return "%d minutes" % (seconds // 60)
    hours = seconds // 3600
    return "%d hour%s" % (hours, "" if hours == 1 else "s")


def _save_last_seen(record):
    now = int(time.time())
    if now - record.last_seen < SAVE_LAST_SEEN_SECONDS:
        return
    record.last_seen = now
    try:
        db.session.commit()
    except SQLAlchemyError as exc:  # a busy database is no reason to refuse the request
        db.session.rollback()
        logging.warning("Could not save when a browser was last seen: %s", clean_log_text(exc, 200))


def _delete_old_ones():
    now = time.time()
    db.session.execute(db.delete(SignIn).where(
        (SignIn.last_seen < now - _idle_seconds()) | (SignIn.created_at < now - _longest_seconds())))


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _fingerprint(account):
    """Tells whether the account changed. Without the session key it reveals nothing."""
    key = str(current_app.secret_key).encode("utf-8")
    text = "\0".join(account).encode("utf-8", "surrogateescape")
    return hmac.new(key, text, hashlib.sha256).hexdigest()
