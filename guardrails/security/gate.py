"""The gate in front of every route: same origin for changes, then sign-in."""

import logging

from flask import current_app, jsonify, redirect, request, url_for
from flask_login import current_user

from guardrails.extensions import login_manager
from guardrails.security.origin import origin_is_same, origin_label, request_origin
from guardrails.textsafe import clean_log_text

# Paths that answer JSON (401 instead of a redirect to the login page).
API_PATH_PREFIXES = ("/api/", "/gateway/api/")
API_EXACT_PATHS = frozenset({"/api", "/gateway/api", "/apispec_1.json"})
# Endpoints reachable without signing in. Everything else, including 404s and
# blueprint routes registered later (gateway mode), requires a signed-in user.
PUBLIC_ENDPOINTS = frozenset({"auth.login", "static", "system.health_check"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def is_api_path(path):
    path = path or ""
    return path in API_EXACT_PATHS or path.startswith(API_PATH_PREFIXES)


@login_manager.unauthorized_handler
def unauthorized():
    if is_api_path(request.path):
        return jsonify({"error": "Sign in required"}), 401
    return redirect(url_for("auth.login"))


def _cross_origin_refused():
    scheme, host, port = request_origin()
    sent = request.headers.get("Origin") or request.headers.get("Referer") or ""
    logging.warning(
        "Refused cross-origin %s %s (from %s, this app is %s://%s:%s). If this is the "
        "app's own page behind a reverse proxy, set TRUSTED_PROXY_HOPS or APP_ORIGIN.",
        request.method,
        clean_log_text(request.path, 120),
        clean_log_text(origin_label(sent), 120),
        scheme,
        clean_log_text(host, 120),
        port,
    )
    if is_api_path(request.path):
        return jsonify({"error": "Cross-origin request refused"}), 403
    return "Cross-origin request refused", 403


def enforce_same_origin_and_login():
    """Global gate: same-origin for state-changing methods, then sign-in."""
    if request.method in STATE_CHANGING_METHODS:
        origin = request.headers.get("Origin")
        if origin is not None:
            if not origin_is_same(origin):
                return _cross_origin_refused()
        else:
            referer = request.headers.get("Referer")
            if referer and not origin_is_same(referer):
                return _cross_origin_refused()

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
