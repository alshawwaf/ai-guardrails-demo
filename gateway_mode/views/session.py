"""Connect, domain, gateway, outbound CA, status and disconnect."""

from __future__ import annotations

from typing import Any, Dict, Optional

from flask_login import login_required

from aiguard.envdefaults import Defaults
from aiguard.validate import ADDRESS_RE

from ..errors import BadInput, not_connected, ok_response
from ..guards import (
    api,
    gateway_context,
    need_idle,
    owner_key,
    refuse_if_closed,
    use_session,
)
from ..inputs import (
    bool_field,
    choice_field,
    int_field,
    ip_field,
    pem_field,
    request_body,
    secret_field,
    text_field,
)
from ..limits import rate_limit
from ..services import connect as connection
from ..status import status_payload, web_connection
from . import bp


@bp.route("/api/status", methods=["GET"])
@login_required
@api
def api_status():
    owner = owner_key()
    # Polling is not activity: an open tab must not keep a session alive forever.
    entry = gateway_context().store.get(owner, touch=False) if owner else None
    return ok_response(status_payload(owner, entry))


def _credentials(data: Dict[str, Any]) -> Dict[str, Optional[str]]:
    auth = choice_field(data, "auth", ("api-key", "password"), label="Sign in with",
                        default="api-key")
    if auth == "api-key":
        return {"api_key": secret_field(data, "api_key", label="The API key", max_len=512)}
    return {"user": text_field(data, "user", label="The username", required=True, max_len=128),
            "password": secret_field(data, "password", label="The password", max_len=512)}


def _login_fields(data: Dict[str, Any], defaults: Defaults) -> connection.Login:
    server = text_field(data, "server", label="The management server address", required=True,
                        max_len=253, pattern=ADDRESS_RE)
    port = int_field(data, "port", label="The port", default=443, lo=1, hi=65535)
    server_type = choice_field(data, "server_type", ("SMS", "MDS"), label="Server type",
                               default="SMS")
    domain = text_field(data, "domain", label="The domain", max_len=128)
    credentials = _credentials(data)
    connection.refuse_other_server(defaults, server, port)
    server_name = text_field(data, "server_name", label="The certificate name", max_len=253,
                             pattern=ADDRESS_RE)
    if server_name is None and defaults.server and defaults.applies_to(server):
        server_name = defaults.server_name or None
    return connection.Login(
        server=server, port=port, server_type=server_type, domain=domain,
        server_name=server_name, ca_pem=pem_field(data, "ca_pem"),
        clear_ca=bool_field(data, "clear_ca"),
        local_ip=ip_field(data, "local_ip", label="This server's IP address"), **credentials)


@bp.route("/api/connect", methods=["POST"])
@login_required
@api
def api_connect():
    ctx = gateway_context()
    login = _login_fields(request_body(), ctx.env_defaults())
    owner = owner_key(create=True)
    if owner is None:
        raise not_connected()
    rate_limit("connect", "connect")
    entry = ctx.store.create(owner)
    need_idle(owner, entry.session, "connect again")
    done = connection.connect(ctx, owner, entry, login)
    return ok_response(dict(status_payload(owner, entry), **done))


@bp.route("/api/domain", methods=["POST"])
@login_required
@api
def api_domain():
    data = request_body()
    domain = text_field(data, "domain", label="The domain", required=True, max_len=128)
    owner, entry, sess = use_session("pick the domain again", connected=True)
    rate_limit("domain", "domain switch")
    info = web_connection(sess.select_domain(domain))
    refuse_if_closed(entry)
    return ok_response({"connect": info,
                        "discover_error": connection.discover(gateway_context(), owner, entry),
                        "status": status_payload(owner, entry)})


@bp.route("/api/disconnect", methods=["POST"])
@login_required
@api
def api_disconnect():
    ctx = gateway_context()
    owner = owner_key()
    entry = ctx.store.get(owner, touch=False) if owner else None
    if entry is not None:
        # also refuses while a request (connect, plan, prompt...) is talking to a server
        need_idle(owner, entry.session, "disconnect")
    dropped = ctx.store.drop(owner) if owner else False
    return ok_response({"connected": False, "dropped": dropped,
                        "status": status_payload(owner, None)})


@bp.route("/api/gateway", methods=["POST"])
@login_required
@api
def api_gateway():
    data = request_body()
    name = text_field(data, "name", label="The gateway name", required=True, max_len=128)
    owner, entry, sess = use_session("pick the gateway again", connected=True)
    rate_limit("gateway", "gateway choice")
    gw = sess.select_gateway(name)
    return ok_response({"gateway": gw.to_dict(), "status": status_payload(owner, entry)})


@bp.route("/api/outbound-ca", methods=["POST"])
@login_required
@api
def api_outbound_ca():
    ctx = gateway_context()
    data = request_body()
    clear = bool_field(data, "clear")
    from_mgmt = not clear and bool_field(data, "from_management")
    pem = None if (clear or from_mgmt) else pem_field(data, "ca_pem")
    if not clear and not from_mgmt and not pem:
        raise BadInput("Paste the gateway's outbound CA certificate (PEM)", field="ca_pem")
    # A running preflight or scene reads the current file: change it only when idle.
    owner, entry, sess = use_session("set the outbound CA again", create=not from_mgmt,
                                     connected=from_mgmt)
    rate_limit("outbound-ca", "outbound CA")
    cert: Optional[Dict[str, Any]] = None
    if clear:
        source, done = "cleared", "cleared"
        connection.forget_outbound_ca(ctx, entry)
    else:
        source, done = "upload", "set"
        if from_mgmt:
            source, done = "management", "read from the management server"
            pem, cert = connection.read_outbound_ca(sess)
        connection.trust_outbound_ca(ctx, entry, pem or "")
    sess.log.info("web", "outbound CA for provider traffic %s" % done,
                  name=(cert or {}).get("name"))
    return ok_response({"outbound_ca": not clear, "source": source, "certificate": cert,
                        "status": status_payload(owner, entry)})
