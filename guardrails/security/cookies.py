"""When cookies get the Secure flag, which keeps them off plain http."""

from flask import current_app
from flask.sessions import SecureCookieSessionInterface

from guardrails.security.origin import browser_uses_https


def cookies_are_secure():
    """True with SESSION_COOKIE_SECURE, and whenever the browser came over https."""
    return current_app.config["SESSION_COOKIE_SECURE"] or browser_uses_https()


class SessionCookie(SecureCookieSessionInterface):
    """Flask's session cookie, Secure without a setting on every https address."""

    def get_cookie_secure(self, app):
        return cookies_are_secure()
