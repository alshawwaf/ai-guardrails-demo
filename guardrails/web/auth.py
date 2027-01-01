"""Signing in and out."""

import hmac
import logging

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_limiter.util import get_remote_address
from flask_login import current_user, login_required, login_user, logout_user

from guardrails.config import PLACEHOLDER_PASSWORDS
from guardrails.extensions import limiter
from guardrails.security.auth import (
    GATEWAY_SESSION_KEY,
    LOGIN_NOT_CONFIGURED_MSG,
    User,
    admin_login_config,
    end_gateway_session,
    password_matches,
)
from guardrails.textsafe import clean_log_text

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(
    "10 per minute",
    methods=["POST"],
    error_message="Too many sign-in attempts. Wait a minute and try again.",
)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("pages.playground"))

    admin_email, pw_hash, admin_pass, problem = admin_login_config()

    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")
        if problem:
            # Never compare against unset/empty/placeholder credentials.
            flash(problem, "error")
            return render_template("login.html"), 503
        if (
            not isinstance(email, str)
            or not isinstance(password, str)
            or not email.strip()
            or not password
            or len(email) > 320
            or len(password) > 1024
        ):
            flash("Enter your email and password.", "error")
            return render_template("login.html"), 400
        if password in PLACEHOLDER_PASSWORDS:
            flash(LOGIN_NOT_CONFIGURED_MSG, "error")
            return render_template("login.html"), 503

        email_ok = hmac.compare_digest(
            email.strip().lower().encode("utf-8"), admin_email.lower().encode("utf-8")
        )
        password_ok = password_matches(password, pw_hash, admin_pass)
        if email_ok and password_ok:
            # A fresh session: nothing from before this sign-in (an old
            # gw_sid in particular) carries over.
            old_gw_sid = session.get(GATEWAY_SESSION_KEY)
            session.clear()
            end_gateway_session("admin", old_gw_sid)
            login_user(User(id="admin"))
            logging.info("Admin signed in from %s", clean_log_text(get_remote_address(), 64))
            return redirect(url_for("pages.playground"))
        logging.warning(
            "Failed sign-in from %s", clean_log_text(get_remote_address(), 64)
        )
        flash("Invalid email or password.", "error")
        return render_template("login.html"), 401

    return render_template("login.html", login_problem=problem)


@bp.route("/logout")
@login_required
def logout():
    end_gateway_session(current_user.get_id(), session.get(GATEWAY_SESSION_KEY))
    # Drop everything (gw_sid included); logout_user() afterwards still marks a
    # remember-me cookie for deletion.
    session.clear()
    logout_user()
    return redirect(url_for("auth.login"))
