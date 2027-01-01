"""Which web pages may call this app: its own pages, and origins listed by the operator."""

import logging
import re
from urllib.parse import urlsplit

from flask import current_app, request

_DEFAULT_PORTS = {"http": 80, "https": 443}
# Host and port, nothing that could end a header value early (FRAME_ANCESTORS).
_ORIGIN_NETLOC = re.compile(r"(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?")


def parse_origins(raw):
    """The explicit http(s) origins in a comma-separated list.

    "*" and malformed entries are dropped: every list here grants something to the
    origins in it, so a wildcard would grant it to any web page.
    """
    origins = []
    for item in (raw or "").split(","):
        candidate = item.strip().rstrip("/")
        if not candidate or "*" in candidate:
            continue
        try:
            parts = urlsplit(candidate)
            _ = parts.port  # raises ValueError on a bad port
        except ValueError:
            continue
        if (
            parts.scheme.lower() in ("http", "https")
            and parts.hostname
            and _ORIGIN_NETLOC.fullmatch(parts.netloc)
            and not parts.path
            and not parts.query
            and not parts.fragment
        ):
            origin = "%s://%s" % (parts.scheme.lower(), parts.netloc.lower())
            if origin not in origins:
                origins.append(origin)
    return origins


def read_origins(name, raw):
    """parse_origins() for the setting ``name``, with a warning about entries not used."""
    entries = [entry.strip() for entry in (raw or "").split(",") if entry.strip()]
    origins = parse_origins(raw)
    if "*" in entries:
        logging.warning(
            "%s contains '*', which is not allowed and was ignored. List explicit origins, "
            "for example https://devhub.example.com.", name)
    dropped = [e for e in entries if e != "*" and e.rstrip("/").lower() not in origins]
    if dropped:
        logging.warning(
            "%s: %d entries ignored. An entry is scheme, host and port only, for example "
            "https://devhub.example.com.", name, len(dropped))
    return origins


def configure_cors(flask_app, raw):
    """Enable flask_cors for /api/* only for explicit origins. Returns the origins used.

    Every /api/* route needs the signed-in session cookie, so the listed origins
    get Access-Control-Allow-Credentials and must call with credentials:'include'.
    The cookie is SameSite=Lax: browsers send it only from same-site origins
    (another subdomain of the same site, another port of the same host), never
    from a cross-site origin, so CORS_ORIGINS cannot open the API to other sites.
    """
    origins = read_origins("CORS_ORIGINS", raw)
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


def browser_uses_https():
    """True when the browser is known to have used an https address for this request."""
    scheme, host, port = request_origin()
    if scheme == "https":
        return True
    # A tunnel that forwards plain http does not say that the browser used https.
    # APP_ORIGIN does, for its own host name.
    return port == _DEFAULT_PORTS[scheme] and ("https", host, 443) in _app_origins()


def _app_origins():
    return [_origin_tuple(origin) for origin in current_app.config["APP_ORIGINS"]]


def origin_is_same(value, allow_cors=False):
    """True if an Origin/Referer URL is exactly this app's origin.

    Scheme, host name and port must all match the request's own origin (see
    request_origin) or an APP_ORIGIN entry. A page on another port or scheme of the
    same host is another origin. ``allow_cors`` also accepts the origins in
    CORS_ORIGINS, which are trusted for /api/* only.
    """
    origin = _origin_tuple(value)
    if origin is None:
        return False
    accepted = [request_origin(), *_app_origins()]
    if allow_cors:
        accepted += map(_origin_tuple, current_app.config["CORS_ALLOWED_ORIGINS"])
    return origin in accepted


def differs_only_in_scheme_or_port(value):
    """True for this app's own host name under another scheme or port."""
    origin = _origin_tuple(value)
    return origin is not None and origin[1] == request_origin()[1]


def origin_label(value):
    """'scheme://host:port' of an Origin/Referer value for a log line (no path or query)."""
    try:
        parts = urlsplit((value or "").strip())
    except ValueError:
        return "invalid"
    if parts.scheme and parts.netloc:
        return "%s://%s" % (parts.scheme, parts.netloc)
    return (value or "").strip()[:40] or "-"
