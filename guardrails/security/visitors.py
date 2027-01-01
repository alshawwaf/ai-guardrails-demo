"""Telling visitors apart, so that one of them cannot use up the limits of another."""

import logging
import secrets

from flask import current_app, request
from flask_login import current_user
from itsdangerous import BadData, URLSafeTimedSerializer

from guardrails.security.cookies import cookies_are_secure
from guardrails.security.sign_ins import current_sign_in_id

# A browser that has signed in before. It has its own count of wrong passwords, so nobody
# else can keep the presenter out.
BROWSER_COOKIE = "known_browser"
BROWSER_COOKIE_DAYS = 180
_PROXY_WARNED = "guardrails_proxy_warned"


def visitor_key():
    """What the request limits count by: the sign-in, or the client address without one."""
    if current_user and current_user.is_authenticated:
        return "sign-in:%s" % current_sign_in_id()
    return "address:%s" % request.remote_addr


def sign_in_key():
    """What wrong passwords are counted by: a known browser, or a client address."""
    browser = _known_browser()
    if browser:
        return "browser:" + browser
    # Without TRUSTED_PROXY_HOPS the address is that of the proxy. What the proxy says
    # about the client still tells visitors apart; the second limit covers false claims.
    return "address:%s/%s" % (request.remote_addr, _claimed_address())


def sign_in_total_key():
    """The second limit: everybody who arrives from one address, whatever they claim."""
    browser = _known_browser()
    return "browser:" + browser if browser else "from:%s" % request.remote_addr


def _claimed_address():
    """The last entry of X-Forwarded-For while it is not trusted, else ''."""
    if current_app.config["TRUSTED_PROXY_HOPS"]:
        return ""
    return request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()[:64]


def warn_about_unknown_proxy():
    """Say once that the app stands behind a proxy it was not told about."""
    if _claimed_address() and not current_app.extensions.get(_PROXY_WARNED):
        current_app.extensions[_PROXY_WARNED] = True
        logging.warning(
            "Requests arrive through a proxy, but TRUSTED_PROXY_HOPS is 0, so the logs show "
            "the address of the proxy. Set it to the number of proxies in front of the app, "
            "if the app cannot be reached without them.")


def _signer():
    return URLSafeTimedSerializer(current_app.secret_key, salt="guardrails.known-browser")


def _known_browser():
    cookie = request.cookies.get(BROWSER_COOKIE)
    if not cookie:
        return None
    try:
        return str(_signer().loads(cookie, max_age=BROWSER_COOKIE_DAYS * 24 * 3600))
    except BadData:
        return None


def remember_browser(response):
    """Mark the browser of a successful sign-in. The mark alone does not sign anybody in."""
    browser = _known_browser() or secrets.token_hex(16)
    response.set_cookie(
        BROWSER_COOKIE, _signer().dumps(browser), max_age=BROWSER_COOKIE_DAYS * 24 * 3600,
        path="/login", httponly=True, samesite="Lax", secure=cookies_are_secure())
    return response
