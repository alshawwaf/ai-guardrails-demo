"""The security headers of every answer."""

from flask import current_app, request

from guardrails.security.origin import browser_uses_https

HSTS_SECONDS = 30 * 24 * 60 * 60
# The browser features no page of this app uses.
PERMISSIONS_POLICY = "camera=(), geolocation=(), microphone=(), payment=(), usb=()"


def content_security_policy(frame_ancestors=()):
    """Everything comes from this server: no inline script or style, no other host.

    Images may also be data: URLs, which the stylesheet of Swagger UI uses for its icons.
    """
    return "; ".join([
        "default-src 'self'",
        "script-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        " ".join(["frame-ancestors 'self'", *frame_ancestors]),
    ])


def add_security_headers(response):
    """After a request: add the headers that the answer does not have yet."""
    headers = response.headers
    headers.setdefault("X-Content-Type-Options", "nosniff")
    headers.setdefault("Referrer-Policy", "same-origin")
    headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
    if browser_uses_https():
        headers.setdefault("Strict-Transport-Security", "max-age=%d" % HSTS_SECONDS)
    if request.endpoint != "static":
        # Pages and answers hold prompts and settings. Nothing may keep a copy.
        headers.setdefault("Cache-Control", "no-store")
    if response.mimetype == "text/html":
        headers.setdefault(
            "Content-Security-Policy",
            content_security_policy(current_app.config["FRAME_ANCESTORS"]))
    return response
