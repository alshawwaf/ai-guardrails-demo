"""Which web pages may call this app: its own pages, and origins listed by the operator."""

import logging
from urllib.parse import urlsplit

from flask import current_app, request

from guardrails.logging_setup import startup_warning

_DEFAULT_PORTS = {"http": 80, "https": 443}


def parse_cors_origins(raw):
    """Explicit http(s) origins from a comma-separated CORS_ORIGINS value.

    "*" and malformed entries are dropped: a wildcard would let any web page
    drive the API from a signed-in browser.
    """
    origins = []
    for item in (raw or "").split(","):
        candidate = item.strip().rstrip("/")
        if not candidate or candidate == "*":
            continue
        try:
            parts = urlsplit(candidate)
            _ = parts.port  # raises ValueError on a bad port
        except ValueError:
            continue
        if (
            parts.scheme.lower() in ("http", "https")
            and parts.hostname
            and not parts.path
            and not parts.query
            and not parts.fragment
            and "*" not in parts.netloc
        ):
            origin = "%s://%s" % (parts.scheme.lower(), parts.netloc.lower())
            if origin not in origins:
                origins.append(origin)
    return origins


def configure_cors(flask_app, raw):
    """Enable flask_cors for /api/* only for explicit origins. Returns the origins used.

    Every /api/* route needs the signed-in session cookie, so the listed origins
    get Access-Control-Allow-Credentials and must call with credentials:'include'.
    The cookie is SameSite=Lax: browsers send it only from same-site origins
    (another subdomain of the same site, another port of the same host), never
    from a cross-site origin, so CORS_ORIGINS cannot open the API to other sites.
    """
    raw = (raw or "").strip()
    entries = [e.strip() for e in raw.split(",") if e.strip()]
    origins = parse_cors_origins(raw)
    if "*" in entries:
        startup_warning(
            "CORS_ORIGINS contains '*', which is not allowed and was ignored. "
            "List explicit origins (for example https://devhub.example.com) to enable CORS for /api/*."
        )
    dropped = [e for e in entries if e != "*" and e.rstrip("/").lower() not in origins]
    if dropped:
        startup_warning(
            "CORS_ORIGINS entries ignored (not an http(s) origin): %d" % len(dropped)
        )
    if origins:
        from flask_cors import CORS  # optional dependency, only needed when enabled

        CORS(
            flask_app,
            resources={r"/api/*": {"origins": origins, "supports_credentials": True}},
        )
        logging.info(
            "CORS_ORIGINS: %d origin(s) may call /api/* with the signed-in user's "
            "session (credentials). The session cookie is SameSite=Lax, so this works "
            "only for same-site origins; cross-site callers get 401.",
            len(origins),
        )
    return origins


def _split_netloc(netloc):
    """(host, port or None) from 'host', 'host:port' or '[v6]:port'."""
    try:
        parts = urlsplit("//" + (netloc or ""))
        return (parts.hostname or "").lower(), parts.port
    except ValueError:
        return "", None


def _origin_tuple(value):
    """(scheme, host, port) of an http(s) origin or URL with the port made explicit; else None."""
    try:
        parts = urlsplit((value or "").strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    return scheme, host, (port if port is not None else _DEFAULT_PORTS[scheme])


def _last_header_value(name):
    values = [v.strip() for v in request.headers.get(name, "").split(",") if v.strip()]
    return values[-1] if values else ""


def request_origin():
    """(scheme, host, port) the browser addressed this request to.

    With TRUSTED_PROXY_HOPS set, ProxyFix has already applied X-Forwarded-*
    to the request. Without it, X-Forwarded-Proto/Host/Port (set by a proxy
    such as nginx or Traefik) are still used here: a browser cannot add them to
    a cross-site request (custom headers need a CORS preflight, which fails),
    so they cannot help a forged request pass; they only describe the proxy's
    public side. Without a port anywhere, the scheme's default port applies.
    """
    scheme = (request.scheme or "http").lower()
    netloc = request.host
    forwarded_port = None
    if not current_app.config["TRUSTED_PROXY_HOPS"]:
        proto = _last_header_value("X-Forwarded-Proto").lower()
        if proto in _DEFAULT_PORTS:
            scheme = proto
        netloc = _last_header_value("X-Forwarded-Host") or netloc
        port_text = _last_header_value("X-Forwarded-Port")
        if port_text.isdigit() and 0 < int(port_text) < 65536:
            forwarded_port = int(port_text)
    host, port = _split_netloc(netloc)
    if port is None:
        port = forwarded_port or _DEFAULT_PORTS.get(scheme, 80)
    return scheme, host, port


def origin_is_same(value):
    """True if an Origin/Referer URL is exactly this app's origin (or a listed one).

    Scheme, host name and port must all match the request's own origin (see
    request_origin), an APP_ORIGIN entry or a CORS_ORIGINS entry. A page on
    another port or scheme of the same host is another origin and is refused.
    """
    origin = _origin_tuple(value)
    if origin is None:
        return False
    listed = current_app.config["CORS_ALLOWED_ORIGINS"] + current_app.config["APP_ORIGINS"]
    for allowed in listed:
        if origin == _origin_tuple(allowed):
            return True
    return origin == request_origin()


def origin_label(value):
    """'scheme://host:port' of an Origin/Referer value for a log line (no path or query)."""
    try:
        parts = urlsplit((value or "").strip())
    except ValueError:
        return "invalid"
    if parts.scheme and parts.netloc:
        return "%s://%s" % (parts.scheme, parts.netloc)
    return (value or "").strip()[:40] or "-"
