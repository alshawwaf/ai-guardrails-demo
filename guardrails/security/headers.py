"""Security headers, and where the chart library comes from (the CSP depends on it)."""

import os

from flask import current_app, request, url_for

from guardrails.security.gate import is_api_path

# Chart.js: a copy at static/vendor/chart.umd.js (served from this origin) is
# used when present; otherwise this one pinned file from jsDelivr. It is loaded
# only on the pages that draw charts, never where keys or passwords are typed
# (Settings, sign-in, Gateway Mode), and the CSP below allows exactly that file.
CHARTJS_CDN_URL = "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js"
CHARTJS_VENDOR_PATH = "vendor/chart.umd.js"
CHART_ENDPOINTS = frozenset(
    {"pages.index", "pages.playground", "pages.dashboard", "pages.benchmarking"}
)
# Swagger UI (/apidocs/) needs its third-party bundle and an inline init script.
CSP_SCRIPT_EXEMPT_ENDPOINTS = frozenset({"pages.apidocs"})


def chartjs_vendored():
    return os.path.isfile(os.path.join(current_app.static_folder, *CHARTJS_VENDOR_PATH.split("/")))


def chartjs_src():
    """URL of the Chart.js bundle for <script src> (templates/_chartjs.html)."""
    if chartjs_vendored():
        return url_for("static", filename=CHARTJS_VENDOR_PATH)
    return CHARTJS_CDN_URL


def content_security_policy(endpoint):
    """CSP for an HTML page: scripts from this origin only (+ Chart.js on chart pages)."""
    directives = [
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'self'",
    ]
    if endpoint not in CSP_SCRIPT_EXEMPT_ENDPOINTS:
        sources = ["'self'"]
        if endpoint in CHART_ENDPOINTS and not chartjs_vendored():
            sources.append(CHARTJS_CDN_URL)
        directives.insert(0, "script-src " + " ".join(sources))
    return "; ".join(directives)


def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if is_api_path(request.path):
        response.headers.setdefault("Cache-Control", "no-store")
    if response.mimetype == "text/html":
        response.headers.setdefault(
            "Content-Security-Policy", content_security_policy(request.endpoint)
        )
    return response
