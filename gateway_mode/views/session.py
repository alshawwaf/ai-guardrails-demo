"""Connect, domain, gateway, outbound CA, status and disconnect."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from flask_login import login_required

from aiguard import envdefaults as _envdefaults
from aiguard.errors import AiguardError
from aiguard.validate import ADDRESS_RE

from .. import store as _store
from ..errors import BadInput, job_running, not_connected, ok_response
from ..guards import (
    api,
    gateway_context,
    log_path_of,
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
from ..jobs import error_dict
from ..limits import rate_limit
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


@bp.route("/api/connect", methods=["POST"])
@login_required
@api
def api_connect():
    ctx = gateway_context()
    data = request_body()
    server = text_field(data, "server", label="The management server address", required=True,
                        max_len=253, pattern=ADDRESS_RE)
    port = int_field(data, "port", label="The port", default=443, lo=1, hi=65535)
    server_type = choice_field(data, "server_type", ("SMS", "MDS"), label="Server type",
                               default="SMS")
    domain = text_field(data, "domain", label="The domain", max_len=128)
    auth = choice_field(data, "auth", ("api-key", "password"), label="Sign in with",
                        default="api-key")
    api_key = user = password = None
    if auth == "api-key":
        api_key = secret_field(data, "api_key", label="The API key", max_len=512)
    else:
        user = text_field(data, "user", label="The username", required=True, max_len=128)
        password = secret_field(data, "password", label="The password", max_len=512)
    server_name = text_field(data, "server_name", label="The certificate name", max_len=253,
                             pattern=ADDRESS_RE)
    pem = pem_field(data, "ca_pem")
    clear_ca = bool_field(data, "clear_ca")
    local_ip = ip_field(data, "local_ip", label="This server's IP address")
    defaults = ctx.env_defaults()
    env_server = bool(defaults.server) and defaults.applies_to(server)
    if server_name is None and env_server and defaults.server_name:
        server_name = defaults.server_name

    owner = owner_key(create=True)
    if owner is None:
        raise not_connected()
    if ctx.jobs.is_busy(owner):
        raise job_running(fix="Wait for it to finish, then connect again")
    rate_limit("connect", "connect")
    entry = ctx.store.create(owner)
    sess = entry.session
    need_idle(owner, sess, "connect again")
    if pem:
        ctx.store.save_ca(entry, pem, "mgmt")
    elif clear_ca:
        ctx.store.clear_ca(entry, "mgmt")
    if local_ip:
        sess.local_ip = local_ip
        sess.log.info("web", "local IP set by the user", local_ip=local_ip)
    warnings: List[str] = []
    ca_file = str(entry.mgmt_ca) if entry.mgmt_ca else None
    ca_source = "upload" if ca_file else None
    if ca_file is None and not pem and not clear_ca:
        # The installer's CA, read in place: never copied to the per-session CA folder,
        # never deleted (SessionStore.protected).
        env_ca, problem = ctx.env_ca()
        if env_ca is not None:
            ca_file = str(env_ca["path"])
            ca_source = "installer"
            sess.log.info("web", "using the management CA provided by the installer",
                          ca_file=ca_file, sha1=env_ca.get("sha1"))
        elif problem:
            warnings.append("The management certificate provided by the installer (%s) was "
                            "not used: %s." % (_envdefaults.ENV_CA_FILE, problem))
            sess.log.warn("web", "the installer's management CA was not used", reason=problem)
    info = sess.connect(server, port=port, api_key=api_key, user=user, password=password,
                        domain=domain, ca_file=ca_file, server_name=server_name,
                        remember_ca=not ca_file)
    refuse_if_closed(entry)
    info = web_connection(info)
    detected = str(info.get("server_type") or "unknown")
    seen = str(info.get("fingerprint_sha1") or "").upper()
    if (defaults.fingerprint_sha1 and defaults.applies_to(server) and seen
            and seen != defaults.fingerprint_sha1):
        warnings.append("The certificate's SHA-1 (%s) differs from the one the installer saw "
                        "(%s). Compare it with api fingerprint on the server."
                        % (seen, defaults.fingerprint_sha1))
    if server_type == "MDS" and detected == "SMS":
        warnings.append("This is a Security Management Server, not a Multi-Domain Server."
                        + (" The domain was ignored." if domain else ""))
    discover_error = None
    if detected == "MDS" and not info.get("domain"):
        warnings.append("Connected to the Multi-Domain Server (System Data). Pick the domain "
                        "that manages your gateway to see its gateways.")
    else:
        try:
            sess.discover()
        except AiguardError as exc:
            discover_error = error_dict(exc, log_path=log_path_of(entry))
            ctx.store.remember_error(owner, discover_error)
    payload = status_payload(owner, entry)
    payload.update({"connect": info, "warnings": warnings, "discover_error": discover_error,
                    "ca_source": ca_source})
    return ok_response(payload)


@bp.route("/api/domain", methods=["POST"])
@login_required
@api
def api_domain():
    ctx = gateway_context()
    data = request_body()
    domain = text_field(data, "domain", label="The domain", required=True, max_len=128)
    owner, entry, sess = use_session("pick the domain again", connected=True)
    rate_limit("domain", "domain switch")
    info = web_connection(sess.select_domain(domain))
    refuse_if_closed(entry)
    discover_error = None
    try:
        sess.discover()
    except AiguardError as exc:
        discover_error = error_dict(exc, log_path=log_path_of(entry))
        ctx.store.remember_error(owner, discover_error)
    return ok_response({"connect": info, "discover_error": discover_error,
                        "status": status_payload(owner, entry)})


@bp.route("/api/disconnect", methods=["POST"])
@login_required
@api
def api_disconnect():
    ctx = gateway_context()
    owner = owner_key()
    if owner is not None and ctx.jobs.is_busy(owner):
        raise BadInput("An operation is still running", code="web.job_running", status=409,
                       why="Disconnecting now would log out in the middle of it.",
                       fix=["Wait for it to finish, then disconnect"])
    entry = ctx.store.get(owner, touch=False) if owner else None
    busy = _store.session_busy(entry.session) if entry is not None else None
    if busy:
        # A synchronous request (connect, domain, plan, prompt...) is talking to a server.
        raise BadInput("An operation is still running (%s)" % busy, code="web.job_running",
                       status=409, why="Disconnecting now would log out in the middle of it.",
                       fix=["Wait for it to finish (a login can take up to a minute), then "
                            "disconnect"])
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
    cert: Optional[Dict[str, Any]] = None
    if from_mgmt:
        pem, cert = _outbound_ca_from_management(sess)
    if clear:
        # the engine first (it can refuse while an operation runs), then the file
        sess.set_provider_ca_file(None)
        ctx.store.clear_ca(entry, "outbound")
    else:
        previous = entry.outbound_ca
        try:
            path = ctx.store.save_ca(entry, pem or "", "outbound")
        except _store.CaPemError as exc:
            raise BadInput("The outbound CA from the management server could not be used: %s"
                           % exc, code="web.outbound_ca_invalid",
                           fix=["Export it in SmartConsole (gateway > HTTPS Inspection > Step 2: "
                                "Export Certificate) and paste the PEM instead"]) from None
        try:
            sess.set_provider_ca_file(str(path))
        except AiguardError:
            # e.g. engine.busy: the engine keeps the old CA, so the console does too
            ctx.store.restore_ca(entry, "outbound", previous, path)
            raise
    sess.log.info("web", "outbound CA for provider traffic %s" % (
        "cleared" if clear else "read from the management server" if from_mgmt else "set"),
        name=(cert or {}).get("name"))
    return ok_response({"outbound_ca": not clear, "source": "management" if from_mgmt else
                        ("cleared" if clear else "upload"), "certificate": cert,
                        "status": status_payload(owner, entry)})


def _outbound_ca_from_management(sess: Any) -> Tuple[str, Dict[str, Any]]:
    """(PEM, display facts) of the gateway's outbound CA, read with the Management API."""
    manual = ["SmartConsole > Security Policies > HTTPS Inspection > Outbound Policy > Outbound "
              "Certificates: select the CA and export it (or gateway > HTTPS Inspection > "
              "Step 2: Export Certificate)",
              "Paste the PEM (or pick the file) in the outbound CA panel on Preflight"]
    info = sess.outbound_ca()
    pem = info.get("pem")
    cert = {k: info.get(k) for k in ("name", "issued-by", "subject", "valid-from", "valid-to",
                                     "is-default")}
    if not pem:
        pkcs12 = bool(info.get("pkcs12_only"))
        raise BadInput(
            "The management server did not return the outbound CA as a certificate",
            code="web.outbound_ca_pkcs12" if pkcs12 else "web.outbound_ca_missing", status=409,
            why=("This Management API version (1.9.x) returns the outbound CA only as a "
                 "PKCS#12 file, which can hold its private key; AI Guard does not use it."
                 if pkcs12 else "The reply had no public certificate."),
            fix=manual, details={"certificate": cert})
    return str(pem), cert
