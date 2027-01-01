"""Find what a plan needs on the management server. Only ``show-*`` commands."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from .. import gateways as _gateways
from ..errors import MgmtApiError, PlanError
from ..mgmt import api_version_tuple, release_for_api, show_outbound_certificate
from ..steps import HTTPS_ON, OUTBOUND_CA, Step
from .common import _NOT_FOUND
from .model import PlanOptions


def _no_ai_error(client: Any, commands: Iterable[str] = ()) -> PlanError:
    have = getattr(client, "api_version", None)
    release = release_for_api(have) if have else None
    shown = (have or "unknown") + (" (%s)" % release if release else "")
    why = "Needs R82.20 management (API 2.2); server reports API %s." % shown
    names = [c for c in commands if c]
    if have and api_version_tuple(have) >= (2, 2) and names:
        why += (" It does not list any of the AI Agent Security commands (%s)."
                % ", ".join(names))
    return PlanError(
        "This management server has no AI Agent Security support",
        code="plan.ai_unsupported",
        why=why,
        fix=["Upgrade the management server to R82.20 (Management API 2.2), or connect to one",
             Step("Check the version with: aiguard status (or api status on the management "
                  "server)", web="Check the version shown on Connect (or run api status on the "
                                 "management server)")],
        state="Nothing was changed.", details={"api_version": have})


def _check_api_version(client: Any, tpl: dict) -> None:
    need = tpl.get("min_api_version")
    have = getattr(client, "api_version", None)
    if not need or not have:
        return
    if api_version_tuple(have) >= api_version_tuple(need):
        return
    if tpl.get("field_variants"):
        raise _no_ai_error(client)
    release = release_for_api(need)
    raise PlanError(
        "This management server's API is too old for '%s'" % tpl.get("id"),
        code="plan.api_version",
        why="Needs Management API %s%s; server reports API %s%s." % (
            need, " (%s)" % release if release else "", have,
            " (%s)" % release_for_api(have) if release_for_api(have) else ""),
        fix=["Upgrade the management server, or do this change in SmartConsole"],
        state="Nothing was changed.")


def _detect_variant(client: Any, tpl: dict) -> Optional[Tuple[str, Dict[str, Any]]]:
    variants = tpl.get("field_variants")
    if not variants:
        return None
    for name, variant in variants.items():
        if client.has(variant["detect_command"]):
            return name, variant
    raise _no_ai_error(client, [v["detect_command"] for v in variants.values()])


def _find_gateway(client: Any, name: str, gateway_info: Any, log: Any) -> Any:
    wanted = (name or "").strip()
    if gateway_info is not None and (not wanted or gateway_info.name.lower() == wanted.lower()):
        return gateway_info
    if not wanted:
        raise PlanError("No gateway was chosen", code="plan.no_gateway",
                        why="The plan changes the policy of one gateway.",
                        fix=[Step("Pick a gateway: --gateway <name> (aiguard setup lists them)",
                                  web="Pick a gateway on Connect")],
                        state="Nothing was changed.")
    gws = _gateways.discover(client, log=log)
    match = [g for g in gws if g.name == wanted] or [g for g in gws if g.name.lower() == wanted.lower()]
    if not match:
        names = ", ".join(g.name for g in gws) or "none"
        raise PlanError("Gateway '%s' was not found" % wanted, code="plan.gateway_not_found",
                        why="The management server (this domain) lists these gateways and "
                            "clusters: %s." % names,
                        fix=["Pick one of: %s" % names,
                             "On a Multi-Domain Server, check that you are connected to the "
                             "domain that manages the gateway"],
                        state="Nothing was changed.")
    return match[0]


def _check_gateway_version(gw: Any, tpl: dict, warnings: List[str]) -> None:
    need_text = tpl.get("min_gateway_version")
    if not need_text:
        return
    need = _gateways.version_tuple(need_text)
    have = gw.version_tuple() if hasattr(gw, "version_tuple") else _gateways.version_tuple(gw.version)
    if need is None:
        return
    if have is None:
        warnings.append("The software version of %s is unknown; this change needs %s on the "
                        "gateway." % (gw.name, need_text))
        return
    if have < need:
        shown = getattr(gw, "release", None) or gw.version
        raise PlanError(
            "%s runs %s; this change needs %s on the gateway" % (gw.name, shown, need_text),
            code="plan.gateway_version",
            why="AI Agent Security runs on %s gateways and later; installing the policy on an "
                "older gateway fails." % need_text,
            fix=["Upgrade %s to %s (SmartConsole > Gateways & Servers shows the version)"
                 % (gw.name, need_text), "Or pick a %s gateway" % need_text],
            state="Nothing was changed.")


def _resolve_package(client: Any, options: PlanOptions, gw: Any,
                     warnings: List[str]) -> Tuple[str, dict]:
    name, names = _gateways.choose_package(client, gw, options.package)
    if name and gw.policy_package and gw.policy_package.lower() != name.lower():
        warnings.append("%s has policy package %s installed; this plan changes and installs %s."
                        % (gw.name, gw.policy_package, name))
    if not name:
        shown = ", ".join(names) or "none"
        raise PlanError(
            "Cannot tell which policy package to change for %s" % gw.name,
            code="plan.package_unknown",
            why="The gateway reports no installed policy and the management server has %d "
                "packages (%s)." % (len(names), shown),
            fix=[_gateways.package_step("Choose the package: ", " (one of: %s)" % shown),
                 "Or install a policy on %s first (SmartConsole > Install Policy)" % gw.name],
            state="Nothing was changed.")
    try:
        pkg = client.call("show-package", {"name": name, "details-level": "full"})
    except MgmtApiError as exc:
        if exc.api_code != _NOT_FOUND:
            raise
        raise PlanError("Policy package '%s' was not found" % name, code="plan.package_not_found",
                        server_said=exc.server_said,
                        why="The management server has no policy package with that name in "
                            "this domain.",
                        fix=["Check the name in SmartConsole > Security Policies "
                             "(Manage policies and layers)", _gateways.package_step("Then pass ")],
                        state="Nothing was changed.") from None
    return str(pkg.get("name") or name), pkg


def _threat_layer(client: Any, pkg: dict, package: str) -> str:
    layer = _gateways.find_threat_layer(client, pkg, package)
    if layer:
        return layer
    raise PlanError(
        "Policy package %s has no Threat Prevention policy" % package,
        code="plan.no_threat_layer",
        why="AI Agent Security is enforced by a Threat Prevention rule, so the package needs a "
            "Threat Prevention layer.",
        fix=["SmartConsole > Security Policies > Manage policies and layers > %s > Edit: select "
             "Threat Prevention" % package, "Publish, then build the plan again"],
        state="Nothing was changed.")


def _https_layer(pkg: dict, package: str) -> str:
    multi = pkg.get("https-inspection-layers")            # API v2 and later
    if isinstance(multi, dict):
        name = _gateways.object_name(multi.get("outbound-https-layer"))
        if name:
            return name
    name = _gateways.object_name(pkg.get("https-inspection-layer"))      # API v1.9.1 (R81.20)
    if name:
        return name
    raise PlanError(
        "Policy package %s has no HTTPS Inspection policy" % package,
        code="plan.no_https_layer",
        why="The inspect rule goes at the top of the package's outbound HTTPS Inspection layer.",
        fix=["SmartConsole > Security Policies > Manage policies and layers > %s > Edit: select "
             "HTTPS Inspection" % package, "Publish, then build the plan again"],
        state="Nothing was changed.")


def _check_outbound_certificate(client: Any, gw: Any, warnings: List[str]) -> None:
    command = "show-outbound-inspection-certificate"
    if not client.has(command):
        warnings.append("This management server has no %s command, so aiguard could not check "
                        "for an outbound inspection certificate." % command)
        return
    try:
        found = show_outbound_certificate(client)
    except MgmtApiError as exc:
        if exc.api_code != _NOT_FOUND:
            raise
        found = None
    if found is None:
        raise PlanError(
            "No outbound inspection certificate",
            code="plan.no_outbound_ca",
            why="HTTPS Inspection can be turned on only after an outbound CA certificate exists, "
                "and this management server has none.",
            fix=["SmartConsole > %s > HTTPS Inspection > Step 1: create or import the outbound CA"
                 % gw.name,
                 Step("Step 2: deploy that CA to the demo computers (aiguard trust-ca shows how)",
                      web="Step 2: deploy that CA to the demo computers (the outbound CA panel "
                          "on Preflight shows how)", action=OUTBOUND_CA),
                 Step("Publish, then run aiguard fix https-inspection again",
                      web='Publish, then press "Turn on for me" on Preflight again',
                      action=HTTPS_ON)],
            state="Nothing was changed.",
            details={"action": [
                {"id": "https-inspection", "label": "Turn on HTTPS Inspection again (asks for "
                 "approval)", "cli": "aiguard fix https-inspection"},
                {"id": "outbound-ca", "label": "Trust the outbound CA for the demo traffic",
                 "cli": "aiguard trust-ca"}]}) from None


_SCOPE_PROBES = ("show-host", "show-network", "show-group", "show-address-range",
                 "show-group-with-exclusion", "show-security-zone", "show-dynamic-object")


def _scope_object(client: Any, name: str, warnings: List[str]) -> str:
    """Check that ``name`` is an existing network object (read-only)."""
    probed = 0
    for command in _SCOPE_PROBES:
        if not client.has(command):
            continue
        try:
            obj = client.call(command, {"name": name})
        except MgmtApiError as exc:
            if exc.api_code == _NOT_FOUND:
                probed += 1
                continue
            warnings.append("Could not confirm that an object named '%s' exists (%s: %s); the "
                            "rule will fail when applied if it does not." % (name, command, exc.what))
            return name
        return str(obj.get("name") or name) if isinstance(obj, dict) else name
    if probed == 0:
        warnings.append("Could not check that an object named '%s' exists." % name)
        return name
    raise PlanError(
        "No object named '%s' was found" % name, code="plan.scope_not_found",
        why="The rule's protected scope must be an existing host, network or group.",
        fix=["Check the name in SmartConsole > Objects (names are case-sensitive)",
             Step("Or use --scope client (only {host}) or --scope any",
                  web='Or pick another "Protected scope" on Configure: This server only, or '
                      'Any')],
        state="Nothing was changed.")


def _host_with_ip(client: Any, ip: str, own_name: str, log: Any) -> Optional[str]:
    """Name of an existing host object (not the kit's own ``own_name``) whose address is
    ``ip``, or None. Read-only (``show-objects`` IP search). The server refuses a second
    host with the same address (a validation warning), so the plan reuses this one."""
    if not client.has("show-objects"):
        return None
    try:
        reply = client.call("show-objects", {"type": "host", "filter": ip, "ip-only": True,
                                             "details-level": "standard", "limit": 50})
    except MgmtApiError as exc:
        log.info("plan", "could not search for a host with this computer's address",
                 ip=ip, error=exc.what)
        return None
    found: List[str] = []
    for obj in (reply or {}).get("objects") or []:
        if not isinstance(obj, dict) or not obj.get("name"):
            continue
        if str(obj.get("type") or "host") != "host":
            continue
        addrs = [obj.get("ipv4-address"), obj.get("ipv6-address")]
        if any(addrs) and ip not in addrs:
            continue      # a range or network that contains the address, not a host for it
        if str(obj["name"]).lower() == own_name.lower():
            return None   # the kit's own host already exists: the normal update path
        found.append(str(obj["name"]))
    return sorted(found, key=str.lower)[0] if found else None


def _api_at_least(client: Any, version: Any) -> Optional[bool]:
    have = getattr(client, "api_version", None)
    if not version:
        return True
    if not have:
        return None
    return api_version_tuple(have) >= api_version_tuple(version)
