"""The gate in front of every route: same origin for changes, then sign-in."""

import logging
from urllib.parse import urlsplit

from flask import Response, current_app, jsonify, redirect, request, url_for
from flask_login import current_user
from werkzeug.exceptions import HTTPException

from guardrails.extensions import login_manager
from guardrails.security.origin import (
    differs_only_in_scheme_or_port,
    origin_is_same,
    origin_label,
    request_origin,
)
from guardrails.textsafe import CONTROL_CHARS, clean_log_text

# Paths that answer JSON (401 instead of a redirect to the login page).
API_PATH_PREFIXES = ("/api/", "/gateway/api/")
API_EXACT_PATHS = frozenset({"/api", "/gateway/api", "/apispec_1.json"})
# Endpoints reachable without signing in. Everything else, including 404s and
# blueprint routes registered later (gateway mode), requires a signed-in user.
PUBLIC_ENDPOINTS = frozenset({"auth.login", "static", "system.health_check"})
NEXT_MAX_LENGTH = 2000
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def is_api_path(path):
    """True for paths that answer JSON, also when they refuse."""
    path = path or ""
    return path in API_EXACT_PATHS or path.startswith(API_PATH_PREFIXES)


@login_manager.unauthorized_handler
def unauthorized():
    """401 as JSON for the API, the sign-in page for everything else."""
    if is_api_path(request.path):
        return jsonify({"error": "Sign in required"}), 401
    page = request.full_path.rstrip("?") if request.method == "GET" else ""
    return redirect(url_for("auth.login", next=page if page != "/" and is_own_page(page) else None))


def is_own_page(address):
    """True for the address of a page of this app, as a path. Sign-in goes there afterwards,
    so a link must not be able to name another site, an API path or a file."""
    if not address.startswith("/") or address.startswith("//") or len(address) > NEXT_MAX_LENGTH:
        return False
    if "\\" in address or CONTROL_CHARS.search(address):
        return False
    path = urlsplit(address).path
    try:
        endpoint, _values = current_app.url_map.bind("").match(path, method="GET")
    except HTTPException:  # unknown, not for GET, or only a redirect
        return False
    return endpoint not in PUBLIC_ENDPOINTS and not is_api_path(path)


def _cross_origin_refused(sent):
    scheme, host, port = request_origin()
    page = clean_log_text(origin_label(sent), 120)
    logging.warning(
        "Refused cross-origin %s %s (from %s, this app is %s://%s:%s). If this is the app's "
        "own page behind a proxy or tunnel, set APP_ORIGIN=%s and restart the app.",
        request.method, clean_log_text(request.path, 120), page,
        scheme, clean_log_text(host, 120), port, page,
    )
    message = "Cross-origin request refused"
    if differs_only_in_scheme_or_port(sent):
        # Most often a proxy or tunnel that ends https and does not say so.
        message += (
            ". This page was opened at %s, but the request reached the app as %s://%s:%s. If "
            "this is your own app behind a proxy or tunnel, set APP_ORIGIN=%s and restart it"
            % (page, scheme, host, port, page))
    if is_api_path(request.path):
        return jsonify({"error": message}), 403
    # Plain text: the addresses in it come from the request.
    return Response(message, 403, mimetype="text/plain")


def enforce_same_origin_and_login():
    """Global gate: same-origin for state-changing methods, then sign-in."""
    if request.method in STATE_CHANGING_METHODS:
        # Browsers send Origin with every such request; Referer is for old ones.
        sent = request.headers.get("Origin")
        if sent is None:
            sent = request.headers.get("Referer") or None
        # The origins in CORS_ORIGINS may use the API, not the pages or Gateway Mode.
        allow_cors = request.path.startswith("/api/")
        if sent is not None and not origin_is_same(sent, allow_cors):
            return _cross_origin_refused(sent)

    if request.method == "OPTIONS" and request.headers.get(
        "Access-Control-Request-Method"
    ):
        # CORS preflight: an empty response (no view runs, no data returned).
        return current_app.make_default_options_response()

    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if current_user.is_authenticated:
        return None
    return login_manager.unauthorized()
