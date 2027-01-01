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
    warnings: List[str] = []

    _check_api_version(client, tpl)
    variant = _detect_variant(client, tpl)
    gw = _find_gateway(client, options.gateway, gateway_info, log)
    _check_gateway_version(gw, tpl, warnings)
    _run_checks(client, tpl, gw, warnings)
    package, pkg = _resolve_package(client, options, gw, warnings)

    scope = (options.scope or "client").strip() or "client"
    client_ip = _client_ip(options)
    flags = {
        "moderation": bool(options.moderation),
        "install": bool(options.install),
        "add_https_rule": bool(options.add_https_rule),
        "scope_is_client": scope.lower() == "client",
    }
    existing_host = _existing_host(client, tpl, flags, client_ip, warnings, log)
    if existing_host:
        flags["scope_is_client"] = False

    ctx = _context(tpl, options, gw, package, scope, client_ip, variant, warnings)
    ctx.lazy("protected_scope",
             lambda: existing_host or _protected_scope(client, scope, client_ip, warnings))
    ctx.lazy("threat_layer", lambda: _threat_layer(client, pkg, package))
    ctx.lazy("https_layer", lambda: _https_layer(pkg, package))

    builder = _StepBuilder(client, ctx, secrets, package, gw, warnings, _recorded_uids(state, client))
    steps = [builder.build(raw) for raw in tpl["steps"] if _when_ok(raw.get("when"), flags)]
    _warn_about_rules(steps, ctx, gw, scope, warnings)

    install_def = next((s for s in tpl["steps"] if s.get("kind") == "install"), None) or {}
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
    plan._secrets = {k: secrets[k] for s in steps  # type: ignore[attr-defined]  # not a field
                     for k in s.secret_keys}
    log.info("plan", "plan %s ready" % plan.plan_id, template=plan.template, gateway=plan.gateway,
             package=plan.package, threat_layer=plan.threat_layer, https_layer=plan.https_layer,
             protected_scope=plan.protected_scope, variant=plan.field_variant,
             steps=["%s:%s" % (s.id, s.action) for s in steps], warnings=warnings,
             ms=int((time.monotonic() - t0) * 1000))
    log.debug("plan", "api calls", plan_id=plan.plan_id, calls=plan.api_calls())
    for w in warnings:
        log.warn("plan", w)
    return plan


def _run_checks(client: Any, tpl: dict, gw: Any, warnings: List[str]) -> None:
    """What the session and the template ask for before anything is planned."""
    if getattr(client, "read_only", False):
        warnings.append("This session is read-only: you can review the plan, but applying it "
                        "needs a read-write login.")
    for check in tpl.get("checks") or []:
        if check != "outbound_certificate":
            raise PlanError("Template '%s' asks for an unknown check '%s'" % (tpl["id"], check),
                            code="plan.template", state="Nothing was changed.")
        _check_outbound_certificate(client, gw, warnings)


def _client_ip(options: PlanOptions) -> Optional[str]:
    if not options.client_ip:
        return None
    try:
        return str(ipaddress.ip_address(str(options.client_ip).strip()))
    except ValueError:
        raise PlanError("'%s' is not an IP address" % _short(str(options.client_ip), 60),
                        code="plan.bad_option",
                        fix=[Step("Give {host}'s IPv4 address, or use --scope any",
                                  web='Give the IPv4 address of {host}, or pick "Protected '
                                      'scope" Any on Configure')],
                        state="Nothing was changed.") from None


def _existing_host(client: Any, tpl: dict, flags: Dict[str, bool], client_ip: Optional[str],
                   warnings: List[str], log: Any) -> Optional[str]:
    """Another host object that already has this computer's address. The server would refuse a
    second one, so the rule uses it (the kit does not create, change or delete it)."""
    adds_host = any(s.get("command") == "add-host" and _when_ok(s.get("when"), flags)
                    for s in tpl["steps"])
    if not (flags["scope_is_client"] and client_ip and adds_host):
        return None
    name = _host_with_ip(client, client_ip, client_host_name(client_ip), log)
    if name:
        warnings.append("Host object %s already has this computer's address %s: the rule "
                        "uses it as the protected scope (no new host object; rollback "
                        "leaves it alone)." % (name, client_ip))
    return name


def _context(tpl: dict, options: PlanOptions, gw: Any, package: str, scope: str,
             client_ip: Optional[str], variant: Any, warnings: List[str]) -> _Context:
    """The values the template's placeholders stand for."""
    tpl_vars = dict(tpl.get("variables") or {})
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
    if gw.is_cluster and not gw.cluster_members:
        warnings.append("The members of cluster %s are unknown; gateway scripts are sent to the "
                        "cluster object." % gw.name)
    ctx.set("script_targets", gw.script_targets())
    ctx.set("gateway_set_command", "set-simple-cluster" if gw.is_cluster else "set-simple-gateway")
    ctx.set("gateway_show_command", "show-simple-cluster" if gw.is_cluster else "show-simple-gateway")
    ctx.set("client_host_name", client_host_name(client_ip) if client_ip else None)
    if variant is not None:
        name, fields = variant
        ctx.set("ai.variant", name)
        for key, value in fields.items():
            ctx.set("ai." + key, value)
    return ctx


def _protected_scope(client: Any, scope: str, client_ip: Optional[str],
                     warnings: List[str]) -> Optional[str]:
    if scope.lower() == "client":
        # None -> the renderer raises the friendly "IP address is unknown" error.
        return client_host_name(client_ip) if client_ip else None
    if scope.lower() == "any":
        return "Any"
    return _scope_object(client, scope, warnings)


def _warn_about_rules(steps: List[PlanStep], ctx: _Context, gw: Any, scope: str,
                      warnings: List[str]) -> None:
    everything = scope.lower() == "any"
    found = [_lost_protection(steps, ctx, gw.name, everything=everything)]
    if everything:
        found.append(_inspect_everything(steps, ctx, gw.name))
    warnings.extend(w for w in found if w)


def _api_name(version: Any) -> str:
    """"2.2 (R82.20)", or only the number for an API version without a known release."""
    release = release_for_api(version)
    return "%s (%s)" % (version, release) if release else str(version)


class _StepBuilder(object):
    """Turns the steps of a template into the steps of one plan. Reads what is on the server,
    and adds what the user has to know to ``warnings``."""

    def __init__(self, client: Any, ctx: _Context, secrets: Dict[str, str], package: str, gw: Any,
                 warnings: List[str], recorded: set) -> None:
        self.client, self.ctx, self.secrets = client, ctx, secrets
        self.package, self.gw = package, gw
        self.warnings, self.recorded = warnings, recorded

    def build(self, raw: dict) -> PlanStep:
        kind = raw["kind"]
        r = _Renderer(self.ctx, self.secrets, raw["id"])
        describe = r.render(raw.get("describe") or "")
        if kind == "publish":
            return PlanStep(id=raw["id"], kind=kind, command="publish",
                            describe=describe or "Publish the session", payload={},
                            display_payload={}, rollback=None, manual_steps=[], action="publish")
        if kind == "install":
            return self._install(raw, describe)
        manual = [str(x) for x in r.render(raw.get("manual_steps") or [])]
        if kind == "manual":
            return PlanStep(id=raw["id"], kind=kind, command=None, describe=describe, payload={},
                            display_payload={}, rollback=None, manual_steps=manual, action="manual")
        step = self._rendered(raw, r, describe, manual)
        if self._by_hand(raw, step):
            return step
        if kind == "script":
            step.read_first = _read_first_payload(step.payload) if step.rollback else None
            return step
        current = _probe(self.client, step.exists, self.warnings) if step.exists else None
        if kind == "add":
            if current is not None:
                self._add_existing(raw, r, step, current)
        else:
            self._set(step, current)
        return step

    def _install(self, raw: dict, describe: str) -> PlanStep:
        payload = {"policy-package": self.package, "targets": [self.gw.name],
                   "access": bool(raw.get("access", False)),
                   "threat-prevention": bool(raw.get("threat_prevention", True))}
        parts = [p for p, on in (("Access Control", payload["access"]),
                                 ("Threat Prevention", payload["threat-prevention"])) if on]
        return PlanStep(id=raw["id"], kind="install", command="install-policy",
                        describe=describe or "Install %s (%s) on %s" % (
                            self.package, " + ".join(parts), self.gw.name),
                        payload=payload, display_payload=copy.deepcopy(payload), rollback=None,
                        manual_steps=[], action="install")

    def _rendered(self, raw: dict, r: _Renderer, describe: str, manual: List[str]) -> PlanStep:
        """The step as the template has it, before a look at the server."""
        sid, kind = raw["id"], raw["kind"]
        command = r.render(raw["command"])
        payload = r.render(raw.get("payload") or {}, display=False)
        display = r.render(raw.get("payload") or {}, display=True)
        for version, extra in sorted((raw.get("api_payload") or {}).items(),
                                     key=lambda kv: api_version_tuple(kv[0])):
            if _api_at_least(self.client, version):      # fields only newer APIs accept
                payload = _merge(payload, r.render(extra, display=False))
                display = _merge(display, r.render(extra, display=True))
        if command.endswith("-threat-profile") and _blade_text(payload):
            describe += ". Protections: " + _blade_text(payload)
        return PlanStep(id=sid, kind=kind, command=command, describe=describe, payload=payload,
                        display_payload=display, rollback=self._undo(raw, describe),
                        manual_steps=manual,
                        action=kind if kind in ("add", "script") else "update",
                        exists=self._exists(raw), secret_keys=list(r.used_secrets))

    def _undo(self, raw: dict, describe: str) -> Optional[dict]:
        rb = raw.get("rollback")
        if not rb:
            return None
        r = _Renderer(self.ctx, {}, raw["id"] + " rollback")
        return {
            "command": r.render(rb["command"]),
            "payload": r.render(rb.get("payload") or {}),
            "describe": (r.render(rb["describe"]) if rb.get("describe")
                         else "Undo: " + (describe or raw["id"])),
            "manual_steps": [str(x) for x in r.render(rb.get("manual_steps") or [])],
            "setting": r.render(rb.get("setting") or ""),
        }

    def _exists(self, raw: dict) -> Optional[dict]:
        if not raw.get("exists"):
            return None
        r = _Renderer(self.ctx, {}, raw["id"] + " exists")
        return {"command": r.render(raw["exists"]["command"]),
                "payload": r.render(raw["exists"].get("payload") or {})}

    def _by_hand(self, raw: dict, step: PlanStep) -> bool:
        """True when this server cannot do the step: the user does it in SmartConsole."""
        what = step.describe or step.id
        need = raw.get("min_api_version")
        if not self.client.has(step.command):
            instead = ("This management server has no '%s' command. Do this step in "
                       "SmartConsole: %s" % (step.command, what))
            why = "this management server has no %s command" % step.command
        elif need and _api_at_least(self.client, need) is False:
            # e.g. HTTPS rules by name exist from API 2 (v1.9.1 identifies them by uid or number)
            step.exists = None
            instead = "Do this step in SmartConsole: %s" % what
            why = "it needs Management API %s and this server has API %s" % (
                _api_name(need), _api_name(getattr(self.client, "api_version", None)))
        else:
            return False
        step.action = "manual"
        step.manual_steps = step.manual_steps or [instead]
        self.warnings.append("Step '%s' must be done by hand: %s." % (step.id, why))
        return True

    def _add_existing(self, raw: dict, r: _Renderer, step: PlanStep, current: dict) -> None:
        """The object is there already: update it when it is ours, else refuse."""
        if not _is_ours(current):
            raise self._conflict(raw, r, step, current)
        step.existing_uid = str(current.get("uid")) if current.get("uid") else None
        step.taken_over = step.existing_uid not in self.recorded
        update = r.render(raw["update_command"]) if raw.get("update_command") else None
        if update and self.client.has(update):
            step.command = update
            step.action = "update"
            step.payload = _update_payload(step.payload)
            step.display_payload = _update_payload(step.display_payload)
            shown = {k: v for k, v in step.display_payload.items() if step.payload[k] == v}
            if "new-position" in shown:
                place = _rule_place(self.client, current, step.exists or {})
                current = dict(current, **{"new-position": place})
            step.changes = _changes(current, shown)
        else:
            step.action = "none"
            step.message = "Already exists (created by AI Guard Demo Kit); kept as it is"
        if step.taken_over:
            self.warnings.append(_take_over_warning(step, current))

    def _conflict(self, raw: dict, r: _Renderer, step: PlanStep, current: dict) -> PlanError:
        exists = step.exists or {}
        name = str(step.payload.get("name") or exists.get("payload", {}).get("name") or step.id)
        fix = [_template_step(x) for x in r.render(raw.get("conflict_fix") or [])] or [
            Step("Pick another name with --profile-name / --rule-name",
                 web='Pick another "Threat profile name" / "Threat rule name" on Configure')]
        return PlanError(
            "An object named %s already exists" % name, code="plan.name_conflict",
            why="'%s' already exists on the management server and was not created by AI Guard "
                "Demo Kit (its comments do not say so), so aiguard will not change it." % name,
            fix=fix, state="Nothing was changed.",
            details={"step": step.id, "command": exists.get("command"),
                     "uid": current.get("uid"), "type": current.get("type")})

    def _set(self, step: PlanStep, current: Optional[dict]) -> None:
        """A change of an object that must be there, with the values it has now."""
        if current is None:
            if step.exists:
                raise PlanError(
                    "'%s' was not found" % (step.payload.get("name") or step.id),
                    code="plan.object_not_found",
                    why="Step '%s' changes an existing object, and the management server "
                        "has none with that name." % step.id,
                    fix=["Check the name in SmartConsole"], state="Nothing was changed.")
            return
        if not step.secret_keys and _already_set(current, step.payload):
            step.action = "none"
            step.message = "Already in place"
            return
        step.changes = _changes(current, {k: v for k, v in step.display_payload.items()
                                          if step.payload[k] == v})
        if step.changes:
            step.describe += ": " + _settings_text(
                (c["setting"], "%s -> %s" % (_shown(c["before"]), _shown(c["after"])))
                for c in step.changes)
        if step.rollback:
            step.rollback = _restore_for(step)
            if step.rollback["unknown"]:
                self.warnings.append(_not_restored(step.rollback["unknown"], self.gw.name)
                                     + " Write down the present value before you apply the plan.")


def _template_step(item: Any) -> str:
    """A ``conflict_fix`` item of a template: a string, or {"text", "web"} when the command
    line and the web console need different words."""
    if isinstance(item, dict):
        return Step(str(item["text"]), web=str(item["web"]))
    return str(item)
