"""Build a plan from a template. Nothing is changed on the server."""

from __future__ import annotations

import copy
import ipaddress
import time
from typing import Any, Dict, List, Optional

from .. import redact as _redact
from ..errors import PlanError
from ..mgmt import api_version_tuple, release_for_api
from ..steps import Step
from ..templates import load_template
from .changes import (_already_set, _changes, _merge, _not_restored, _restore_for, _rule_place,
                      _settings_text, _shown, _update_payload)
from .common import _is_ours, _log_of, _now, _probe, _short, _state_or_default
from .model import Plan, PlanOptions, PlanStep, client_host_name, compute_plan_id
from .options import _clean_name, _clean_track, _option, _options_dict
from .plan_warnings import (_blade_text, _inspect_everything, _lost_protection, _recorded_uids,
                            _take_over_warning)
from .render import _Context, _Renderer, _when_ok
from .resolve import (_api_at_least, _check_api_version, _check_gateway_version,
                      _check_outbound_certificate, _detect_variant, _find_gateway, _host_with_ip,
                      _https_layer, _resolve_package, _scope_object, _threat_layer)
from .scripts import _read_first_payload


def build_plan(client: Any, options: PlanOptions, *, secrets: Optional[Dict[str, str]] = None,
               log: Any = None, gateway_info: Any = None, home: Any = None,
               state: Any = None) -> Plan:
    """Build a plan. Makes read-only calls only (``show-*``).

    ``secrets``: ``{"lakera_api_key": "..."}`` when the template needs it.
    ``gateway_info``: the :class:`~aiguard.gateways.GatewayInfo` the caller already has
    (saves a discovery call); otherwise the gateway is looked up by ``options.gateway``.
    ``home``: aiguard home for lab template overrides (``<home>/templates``).
    ``state``: where rollback points are kept; a kit object that none of them covers gets a
    warning before the plan takes it over.
    """
    log = _log_of(client, log)
    state = _state_or_default(state, home)
    t0 = time.monotonic()
    secrets = {str(k): str(v) for k, v in (secrets or {}).items() if v}
    for value in secrets.values():
        _redact.register_secret(value)
    tpl = load_template(options.template or "ai-agent-security", home=home)
    tpl_vars = dict(tpl.get("variables") or {})
    warnings: List[str] = []

    _check_api_version(client, tpl)
    variant = _detect_variant(client, tpl)
    gw = _find_gateway(client, options.gateway, gateway_info, log)
    _check_gateway_version(gw, tpl, warnings)
    if getattr(client, "read_only", False):
        warnings.append("This session is read-only: you can review the plan, but applying it "
                        "needs a read-write login.")
    for check in tpl.get("checks") or []:
        if check == "outbound_certificate":
            _check_outbound_certificate(client, gw, warnings)
        else:
            raise PlanError("Template '%s' asks for an unknown check '%s'" % (tpl["id"], check),
                            code="plan.template", state="Nothing was changed.")

    package, pkg = _resolve_package(client, options, gw, warnings)

    scope = (options.scope or "client").strip() or "client"
    scope_low = scope.lower()
    client_ip: Optional[str] = None
    if options.client_ip:
        try:
            client_ip = str(ipaddress.ip_address(str(options.client_ip).strip()))
        except ValueError:
            raise PlanError("'%s' is not an IP address" % _short(str(options.client_ip), 60),
                            code="plan.bad_option",
                            fix=[Step("Give {host}'s IPv4 address, or use --scope any",
                                      web='Give the IPv4 address of {host}, or pick "Protected '
                                          'scope" Any on Configure')],
                            state="Nothing was changed.") from None
    flags = {
        "moderation": bool(options.moderation),
        "install": bool(options.install),
        "add_https_rule": bool(options.add_https_rule),
        "scope_is_client": scope_low == "client",
    }
    existing_host: Optional[str] = None
    if flags["scope_is_client"] and client_ip and any(
            s.get("command") == "add-host" and _when_ok(s.get("when"), flags)
            for s in tpl["steps"]):
        existing_host = _host_with_ip(client, client_ip, client_host_name(client_ip), log)
        if existing_host:
            # Another host object already has this address: the server would refuse a second
            # one, so the rule uses it (it is not created, changed or deleted by the kit).
            flags["scope_is_client"] = False
            warnings.append("Host object %s already has this computer's address %s: the rule "
                            "uses it as the protected scope (no new host object; rollback "
                            "leaves it alone)." % (existing_host, client_ip))

    ctx = _Context()
    for key, value in tpl_vars.items():
        ctx.set(str(key), value)
    ctx.set("profile_name", _clean_name(_option(options, tpl_vars, "profile_name"),
                                        "profile name", "--profile-name"))
    ctx.set("rule_name", _clean_name(_option(options, tpl_vars, "rule_name"),
                                     "rule name", "--rule-name"))
    ctx.set("track", _clean_track(_option(options, tpl_vars, "track")))
    ctx.set("gateway", gw.name)
    ctx.set("package", package)
    ctx.set("client_ip", client_ip)
    ctx.set("scope", scope)
    ctx.set("lakera_project_id", (options.lakera_project_id or "").strip() or None)
    targets = gw.script_targets()
    if gw.is_cluster and not gw.cluster_members:
        warnings.append("The members of cluster %s are unknown; gateway scripts are sent to the "
                        "cluster object." % gw.name)
    ctx.set("script_targets", targets)
    ctx.set("gateway_set_command", "set-simple-cluster" if gw.is_cluster else "set-simple-gateway")
    ctx.set("gateway_show_command", "show-simple-cluster" if gw.is_cluster else "show-simple-gateway")
    ctx.set("client_host_name", client_host_name(client_ip) if client_ip else None)

    def protected_scope() -> Optional[str]:
        if scope_low == "client" and existing_host:
            return existing_host
        if scope_low == "client":
            # None -> the renderer raises the friendly "IP address is unknown" error.
            return client_host_name(client_ip) if client_ip else None
        if scope_low == "any":
            return "Any"
        return _scope_object(client, scope, warnings)

    ctx.lazy("protected_scope", protected_scope)
    ctx.lazy("threat_layer", lambda: _threat_layer(client, pkg, package))
    ctx.lazy("https_layer", lambda: _https_layer(pkg, package))
    if variant is not None:
        vname, vdata = variant
        ctx.set("ai.variant", vname)
        for key, value in vdata.items():
            ctx.set("ai." + key, value)

    install_def = next((s for s in tpl["steps"] if s.get("kind") == "install"), None) or {}
    recorded = _recorded_uids(state, client)
    steps: List[PlanStep] = []
    for raw in tpl["steps"]:
        if not _when_ok(raw.get("when"), flags):
            continue
        steps.append(_build_step(client, raw, ctx, secrets, package, gw, warnings, recorded))

    warnings.extend(w for w in (
        _lost_protection(steps, ctx, gw.name, everything=scope_low == "any"),
        _inspect_everything(steps, ctx, gw.name) if scope_low == "any" else None) if w)

    used = []
    for s in steps:
        for k in s.secret_keys:
            if k not in used:
                used.append(k)
    plan = Plan(
        plan_id="", server=str(getattr(client, "server", "") or ""),
        domain=getattr(client, "domain", None), gateway=gw.name, package=package,
        threat_layer=ctx.peek("threat_layer"), steps=steps, warnings=warnings,
        created_at=_now(), template=tpl["id"], title=str(tpl.get("title") or tpl["id"]),
        https_layer=ctx.peek("https_layer"), protected_scope=ctx.peek("protected_scope"),
        client_host_name=ctx.peek("client_host_name") if flags["scope_is_client"] else None,
        field_variant=variant[0] if variant else None, is_cluster=bool(gw.is_cluster),
        gateway_uid=gw.uid or None,
        install_access=bool(install_def.get("access", False)),
        install_threat_prevention=bool(install_def.get("threat_prevention", True)),
        options=_options_dict(options),
    )
    plan.plan_id = compute_plan_id(plan)
    plan._secrets = {k: secrets[k] for k in used}  # type: ignore[attr-defined]  # not a field
    log.info("plan", "plan %s ready" % plan.plan_id, template=plan.template, gateway=plan.gateway,
             package=plan.package, threat_layer=plan.threat_layer, https_layer=plan.https_layer,
             protected_scope=plan.protected_scope, variant=plan.field_variant,
             steps=["%s:%s" % (s.id, s.action) for s in steps], warnings=warnings,
             ms=int((time.monotonic() - t0) * 1000))
    log.debug("plan", "api calls", plan_id=plan.plan_id, calls=plan.api_calls())
    for w in warnings:
        log.warn("plan", w)
    return plan


def _build_step(client: Any, raw: dict, ctx: _Context, secrets: Dict[str, str], package: str,
                gw: Any, warnings: List[str], recorded: set) -> PlanStep:
    sid = raw["id"]
    kind = raw["kind"]
    r = _Renderer(ctx, secrets, sid)
    describe = r.render(raw.get("describe") or "") if raw.get("describe") else ""

    if kind == "publish":
        return PlanStep(id=sid, kind=kind, command="publish", describe=describe or "Publish the session",
                        payload={}, display_payload={}, rollback=None, manual_steps=[],
                        action="publish")
    if kind == "install":
        payload = {"policy-package": package, "targets": [gw.name],
                   "access": bool(raw.get("access", False)),
                   "threat-prevention": bool(raw.get("threat_prevention", True))}
        parts = [p for p, on in (("Access Control", payload["access"]),
                                 ("Threat Prevention", payload["threat-prevention"])) if on]
        return PlanStep(id=sid, kind=kind, command="install-policy",
                        describe=describe or "Install %s (%s) on %s" % (package, " + ".join(parts),
                                                                       gw.name),
                        payload=payload, display_payload=copy.deepcopy(payload), rollback=None,
                        manual_steps=[], action="install")
    manual = [str(x) for x in r.render(raw.get("manual_steps") or [])]
    if kind == "manual":
        return PlanStep(id=sid, kind=kind, command=None, describe=describe, payload={},
                        display_payload={}, rollback=None, manual_steps=manual, action="manual")

    command = r.render(raw["command"])
    payload = r.render(raw.get("payload") or {}, display=False)
    display = r.render(raw.get("payload") or {}, display=True)
    for version, extra in sorted((raw.get("api_payload") or {}).items(),
                                 key=lambda kv: api_version_tuple(kv[0])):
        if _api_at_least(client, version):      # fields only newer APIs accept
            payload = _merge(payload, r.render(extra, display=False))
            display = _merge(display, r.render(extra, display=True))
    secret_keys = list(r.used_secrets)
    if command.endswith("-threat-profile") and _blade_text(payload):
        describe += ". Protections: " + _blade_text(payload)

    rollback_def = None
    if raw.get("rollback"):
        rr = _Renderer(ctx, {}, sid + " rollback")
        rb = raw["rollback"]
        rollback_def = {
            "command": rr.render(rb["command"]),
            "payload": rr.render(rb.get("payload") or {}),
            "describe": rr.render(rb["describe"]) if rb.get("describe") else "Undo: " + (describe or sid),
            "manual_steps": [str(x) for x in rr.render(rb.get("manual_steps") or [])],
            "setting": rr.render(rb.get("setting") or ""),
        }
    exists = None
    if raw.get("exists"):
        er = _Renderer(ctx, {}, sid + " exists")
        exists = {"command": er.render(raw["exists"]["command"]),
                  "payload": er.render(raw["exists"].get("payload") or {})}

    step = PlanStep(id=sid, kind=kind, command=command, describe=describe, payload=payload,
                    display_payload=display, rollback=rollback_def, manual_steps=manual,
                    action="add" if kind == "add" else ("script" if kind == "script" else "update"),
                    exists=exists, secret_keys=secret_keys)

    if not client.has(command):
        step.action = "manual"
        if not step.manual_steps:
            step.manual_steps = ["This management server has no '%s' command. Do this step in "
                                 "SmartConsole: %s" % (command, describe or sid)]
        warnings.append("Step '%s' must be done by hand: this management server has no %s "
                        "command." % (sid, command))
        return step
    need = raw.get("min_api_version")
    if need and _api_at_least(client, need) is False:
        # e.g. HTTPS rules by name exist from API 2 (v1.9.1 identifies them by uid or number)
        step.action = "manual"
        step.exists = None
        if not step.manual_steps:
            step.manual_steps = ["Do this step in SmartConsole: %s" % (describe or sid)]
        have = getattr(client, "api_version", None)
        warnings.append("Step '%s' must be done by hand: it needs Management API %s%s and this "
                        "server has API %s%s." % (
                            sid, need, " (%s)" % release_for_api(need) if release_for_api(need)
                            else "", have, " (%s)" % release_for_api(have)
                            if release_for_api(have) else ""))
        return step
    if kind == "script":
        step.read_first = _read_first_payload(payload) if step.rollback else None
        return step

    current = _probe(client, exists, warnings) if exists else None
    if kind == "add":
        if current is None:
            return step
        name = str(payload.get("name") or (exists or {}).get("payload", {}).get("name") or sid)
        if not _is_ours(current):
            fix = [_template_step(x) for x in r.render(raw.get("conflict_fix") or [])] or [
                Step("Pick another name with --profile-name / --rule-name",
                     web='Pick another "Threat profile name" / "Threat rule name" on Configure')]
            raise PlanError(
                "An object named %s already exists" % name, code="plan.name_conflict",
                why="'%s' already exists on the management server and was not created by AI Guard "
                    "Demo Kit (its comments do not say so), so aiguard will not change it." % name,
                fix=fix, state="Nothing was changed.",
                details={"step": sid, "command": (exists or {}).get("command"),
                         "uid": current.get("uid"), "type": current.get("type")})
        step.existing_uid = str(current.get("uid")) if current.get("uid") else None
        step.taken_over = step.existing_uid not in recorded
        update = r.render(raw["update_command"]) if raw.get("update_command") else None
        if update and client.has(update):
            step.command = update
            step.action = "update"
            step.payload = _update_payload(step.payload)
            step.display_payload = _update_payload(step.display_payload)
            shown = {k: v for k, v in step.display_payload.items() if step.payload[k] == v}
            if "new-position" in shown:
                current = dict(current, **{"new-position": _rule_place(client, current, exists)})
            step.changes = _changes(current, shown)
        else:
            step.action = "none"
            step.message = "Already exists (created by AI Guard Demo Kit); kept as it is"
        if step.taken_over:
            warnings.append(_take_over_warning(step, current))
        return step
    # kind == "set"
    if exists and current is None:
        target = str(payload.get("name") or sid)
        raise PlanError("'%s' was not found" % target, code="plan.object_not_found",
                        why="Step '%s' changes an existing object, and the management server "
                            "has none with that name." % sid,
                        fix=["Check the name in SmartConsole"], state="Nothing was changed.")
    if current is not None and not secret_keys and _already_set(current, payload):
        step.action = "none"
        step.message = "Already in place"
        return step
    if current is not None:
        step.changes = _changes(current, {k: v for k, v in display.items() if payload[k] == v})
        if step.changes:
            step.describe += ": " + _settings_text(
                (c["setting"], "%s -> %s" % (_shown(c["before"]), _shown(c["after"])))
                for c in step.changes)
        if step.rollback:
            step.rollback = _restore_for(step, current)
            if step.rollback["unknown"]:
                warnings.append(_not_restored(step.rollback["unknown"], gw.name)
                                + " Write down the present value before you apply the plan.")
    return step


def _template_step(item: Any) -> str:
    """A ``conflict_fix`` item of a template: a string, or {"text", "web"} when the command
    line and the web console need different words."""
    if isinstance(item, dict):
        return Step(str(item["text"]), web=str(item["web"]))
    return str(item)
