"""Trust in the reverse proxies in front of the app."""

from werkzeug.middleware.proxy_fix import ProxyFix


def apply_proxy_fix(flask_app, hops):
    """Wrap flask_app in werkzeug's ProxyFix for exactly ``hops`` proxies (0: no-op)."""
    if not hops:
        return False
    flask_app.wsgi_app = ProxyFix(
        flask_app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops, x_port=hops
    )
    return True
