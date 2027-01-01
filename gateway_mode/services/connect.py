"""Sign in to a management server, read its gateways, and trust the outbound CA."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from aiguard import envdefaults as _envdefaults
from aiguard.errors import AiguardError

from .. import store as _store
from ..context import GatewayContext
from ..errors import BadInput
from ..guards import Key, is_connected, log_path_of, refuse_if_closed
from ..jobs import error_dict
from ..status import web_connection


@dataclass(frozen=True)
class Login:
    """The checked fields of ``POST connect``."""

    server: str
    port: int
    server_type: str
    domain: Optional[str] = None
    api_key: Optional[str] = field(default=None, repr=False)
    user: Optional[str] = None
    password: Optional[str] = field(default=None, repr=False)
    server_name: Optional[str] = None
    ca_pem: Optional[str] = field(default=None, repr=False)
    clear_ca: bool = False
    local_ip: Optional[str] = None


def refuse_other_server(defaults: "_envdefaults.Defaults", server: str, port: int) -> None:
    """With ``AIGUARD_MGMT_LOCK`` on, only the operator's server is allowed."""
    if not defaults.mgmt_lock or defaults.is_server(server, port):
        return
    if not defaults.server:
        fix = "Ask the person who runs this app to set AIGUARD_MGMT_SERVER"
    elif defaults.port in (None, 443):
        fix = "Use the address %s" % defaults.server
    else:
        fix = "Use the address %s with port %d" % (defaults.server, defaults.port)
    raise BadInput("This console only connects to the management server set by its operator",
                   code="web.mgmt_locked", field="server", status=403,
                   why="AIGUARD_MGMT_LOCK is on.", fix=[fix], state="Nothing was sent.")


def connect(ctx: GatewayContext, owner: Key, entry: _store.Entry, login: Login
            ) -> Dict[str, Any]:
    """Sign in and read the gateways: {connect, warnings, discover_error, ca_source}."""
    sess = entry.session
    previous_ca = entry.mgmt_ca
    if login.ca_pem:
        ctx.store.save_ca(entry, login.ca_pem, "mgmt")
    elif login.clear_ca:
        ctx.store.clear_ca(entry, "mgmt")
    ca_file, ca_source, warnings = _management_ca(ctx, entry, login)
    try:
        info = sess.connect(login.server, port=login.port, api_key=login.api_key,
                            user=login.user, password=login.password, domain=login.domain,
                            ca_file=ca_file, server_name=login.server_name,
                            remember_ca=not ca_file)
    except AiguardError:
        if is_connected(sess) and (login.ca_pem or login.clear_ca):
            # the earlier connection goes on, with the CA it was made with
            ctx.store.restore_ca(entry, "mgmt", previous_ca, entry.mgmt_ca)
        raise
    refuse_if_closed(entry)
    if login.local_ip:
        sess.local_ip = login.local_ip
        sess.log.info("web", "local IP set by the user", local_ip=login.local_ip)
    lakera_cleared = bool(info.get("lakera_cleared"))
    info = web_connection(info)
    warnings += _login_warnings(ctx.env_defaults(), login, info, lakera_cleared)
    discover_error = None
    if info.get("server_type") == "MDS" and not info.get("domain"):
        warnings.append("Connected to the Multi-Domain Server (System Data). Pick the domain "
                        "that manages your gateway to see its gateways.")
    else:
        discover_error = discover(ctx, owner, entry)
    return {"connect": info, "warnings": warnings, "discover_error": discover_error,
            "ca_source": ca_source}


def _management_ca(ctx: GatewayContext, entry: _store.Entry, login: Login
                   ) -> Tuple[Optional[str], Optional[str], List[str]]:
    """(CA file, where it comes from, warnings). Without an uploaded CA the installer's is
    read in place: never copied to the per-session CA folder, never deleted
    (``SessionStore.protected``)."""
    if entry.mgmt_ca:
        return str(entry.mgmt_ca), "upload", []
    if login.ca_pem or login.clear_ca:
        return None, None, []
    log = entry.session.log
    env_ca, problem = ctx.env_ca()
    if env_ca is not None:
        path = str(env_ca["path"])
        log.info("web", "using the management CA provided by the installer", ca_file=path,
                 sha1=env_ca.get("sha1"))
        return path, "installer", []
    if not problem:
        return None, None, []
    log.warn("web", "the installer's management CA was not used", reason=problem)
    return None, None, ["The management certificate provided by the installer (%s) was not "
                        "used: %s." % (_envdefaults.ENV_CA_FILE, problem)]


def _login_warnings(defaults: "_envdefaults.Defaults", login: Login, info: Dict[str, Any],
                    lakera_cleared: bool) -> List[str]:
    out = []
    if lakera_cleared:
        out.append("The Guard API key was set for another management server, so it was "
                   "forgotten. Set it again on Configure.")
    seen = str(info.get("fingerprint_sha1") or "").upper()
    if (defaults.fingerprint_sha1 and defaults.applies_to(login.server) and seen
            and seen != defaults.fingerprint_sha1):
        out.append("The certificate's SHA-1 (%s) differs from the one the installer saw "
                   "(%s). Compare it with api fingerprint on the server."
                   % (seen, defaults.fingerprint_sha1))
    if login.server_type == "MDS" and info.get("server_type") == "SMS":
        out.append("This is a Security Management Server, not a Multi-Domain Server."
                   + (" The domain was ignored." if login.domain else ""))
    return out


def discover(ctx: GatewayContext, owner: Key, entry: _store.Entry) -> Optional[Dict[str, Any]]:
    """Read the gateways. A failure does not undo the login: it is returned."""
    try:
        entry.session.discover()
    except AiguardError as exc:
        error = error_dict(exc, log_path=log_path_of(entry))
        ctx.store.remember_error(owner, error, "discover")
        return error
    ctx.store.resolve_error(owner, "discover")
    return None


def trust_outbound_ca(ctx: GatewayContext, entry: _store.Entry, pem: str) -> None:
    """Use ``pem`` for the prompts this server sends. When it cannot be used, the earlier
    CA stays."""
    previous = entry.outbound_ca
    try:
        path = ctx.store.save_ca(entry, pem, "outbound")
    except _store.CaPemError as exc:
        raise BadInput("The outbound CA from the management server could not be used: %s" % exc,
                       code="web.outbound_ca_invalid",
                       fix=["Export it in SmartConsole (gateway > HTTPS Inspection > Step 2: "
                            "Export Certificate) and paste the PEM instead"]) from None
    try:
        entry.session.set_provider_ca_file(str(path))
    except AiguardError:
        # e.g. engine.busy: the engine keeps the old CA, so the console does too
        ctx.store.restore_ca(entry, "outbound", previous, path)
        raise


def forget_outbound_ca(ctx: GatewayContext, entry: _store.Entry) -> None:
    # the engine first (it can refuse while an operation runs), then the file
    entry.session.set_provider_ca_file(None)
    ctx.store.clear_ca(entry, "outbound")


def read_outbound_ca(sess: Any) -> Tuple[str, Dict[str, Any]]:
    """(PEM, display facts) of the gateway's outbound CA, read with the Management API."""
    info = sess.outbound_ca()
    pem = info.get("pem")
    cert = {k: info.get(k) for k in ("name", "issued-by", "subject", "valid-from", "valid-to",
                                     "is-default")}
    if pem:
        return str(pem), cert
    pkcs12 = bool(info.get("pkcs12_only"))
    raise BadInput(
        "The management server did not return the outbound CA as a certificate",
        code="web.outbound_ca_pkcs12" if pkcs12 else "web.outbound_ca_missing", status=409,
        why=("This Management API version (1.9.x) returns the outbound CA only as a "
             "PKCS#12 file, which can hold its private key; AI Guard does not use it."
             if pkcs12 else "The reply had no public certificate."),
        fix=["SmartConsole > Security Policies > HTTPS Inspection > Outbound Policy > Outbound "
             "Certificates: select the CA and export it (or gateway > HTTPS Inspection > "
             "Step 2: Export Certificate)",
             "Paste the PEM (or pick the file) in the outbound CA panel on Preflight"],
        details={"certificate": cert})
