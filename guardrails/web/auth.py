"""Signing in and out."""

import hmac

from flask import Blueprint, flash, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from guardrails.api.helpers import answer_http_error
from guardrails.config import PLACEHOLDER_PASSWORDS
from guardrails.limits import WRONG_PASSWORDS, WRONG_PASSWORDS_FROM_ONE_ADDRESS, limiter
from guardrails.security.audit import audit
from guardrails.security.auth import (
    LOGIN_NOT_CONFIGURED_MSG,
    admin_login_config,
    password_matches,
    sign_in,
    sign_out,
)
from guardrails.security.gate import is_own_page
from guardrails.security.visitors import (
    remember_browser,
    sign_in_key,
    sign_in_total_key,
    warn_about_unknown_proxy,
)

EMAIL_MAX_LENGTH = 320
PASSWORD_MAX_LENGTH = 1024
TOO_MANY = ("Too many sign-in attempts. Wait a minute and try again. Until then, the right password "
            "is refused too.")

bp = Blueprint("auth", __name__)


def _count_wrong_passwords(limit, key_func):
    return limiter.limit(
        limit,
        key_func=key_func,
        methods=["POST"],
        deduct_when=lambda response: response.status_code == 401,
        error_message=TOO_MANY,
    )


@bp.errorhandler(429)
def too_many_requests(error):
    """The sign-in page again, for the limits above. Other limits have the general page."""
    return _refuse(TOO_MANY, 429) if error.description == TOO_MANY else answer_http_error(error)


def _page_after_sign_in():
    wanted = request.args.get("next", "")
    return redirect(wanted if is_own_page(wanted) else url_for("pages.playground"))


@bp.route("/login", methods=["GET", "POST"])
@_count_wrong_passwords(WRONG_PASSWORDS, sign_in_key)
@_count_wrong_passwords(WRONG_PASSWORDS_FROM_ONE_ADDRESS, sign_in_total_key)
def login():
    """The sign-in page, and the answer to its form."""
    if current_user.is_authenticated:
        return _page_after_sign_in()
    if request.method == "POST":
        return _try_to_sign_in()
    return render_template("login.html", login_problem=admin_login_config()[3])


def _try_to_sign_in():
    warn_about_unknown_proxy()
    admin_email, pw_hash, admin_pass, problem = admin_login_config()
    if problem:
        # Never compare against unset, empty or placeholder credentials.
        return _refuse(problem, 503)
    email = (request.form.get("email") or "").strip()
    password = request.form.get("password") or ""
    if not email or not password or len(email) > EMAIL_MAX_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
        return _refuse("Enter your email and password.", 400)
    if password in PLACEHOLDER_PASSWORDS:
        return _refuse(LOGIN_NOT_CONFIGURED_MSG, 503)

    # Both are always checked, so the time of the answer does not tell which one is wrong.
    email_ok = hmac.compare_digest(
        email.lower().encode("utf-8"), admin_email.lower().encode("utf-8"))
    password_ok = password_matches(password, pw_hash, admin_pass)
    if not (email_ok and password_ok):
        audit("Sign-in refused", "wrong email or password")
        return _refuse("Invalid email or password.", 401)
    sign_in()
    audit("Signed in")
    return remember_browser(make_response(_page_after_sign_in()))


def _refuse(message, status):
    flash(message, "error")
    return render_template("login.html"), status


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Only with POST, so that a link on another page cannot sign the presenter out."""
    sign_out()
    audit("Signed out")
    return redirect(url_for("auth.login"))
