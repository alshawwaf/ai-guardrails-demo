"""Fill the variables and secrets into a template (the rules are in :mod:`aiguard.plan`)."""

from __future__ import annotations

import copy
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import redact as _redact
from ..errors import PlanError
from ..steps import Step
from .model import _canonical

_VAR_RE = re.compile(r"\{(secret:[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*"
                     r"(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\}")

# Friendly errors for variables / secrets that are missing (value None or empty).
_VAR_HELP: Dict[str, Tuple[str, str, List[str]]] = {
    "lakera_project_id": (
        "The AI Guardrails project ID is required",
        "The threat profile tells the gateway which AI Guardrails project (policy) to use.",
        ["Check Point Portal > AI Security > AI Guardrails > Projects: open the project (or "
         "New Project with the default policy) and copy its project ID",
         Step("CLI: aiguard setup asks for it; web console: Configure > Project ID",
              web="Enter it on Configure > Project ID")]),
    "client_ip": (
        "This computer's IP address is unknown",
        "With scope 'client' the rule is limited to a host object for this computer's IP "
        "address, and the address could not be determined.",
        [Step("Run the plan from the computer that sends the demo prompts (aiguard finds its "
              "address automatically)",
              web='Enter the address of {host} under "Network address translation" on Connect'),
         Step("Or choose another scope: --scope any, or --scope <existing object name>",
              web='Or pick another "Protected scope" on Configure: Any, or an existing network '
                  'object')]),
}
# The host name and the protected scope are derived from the client IP.
_VAR_HELP["client_host_name"] = _VAR_HELP["client_ip"]
_VAR_HELP["protected_scope"] = _VAR_HELP["client_ip"]
_SECRET_HELP: Dict[str, Tuple[str, str, List[str]]] = {
    "lakera_api_key": (
        "The AI Agent Security (Guard) API key is required",
        "The threat profile needs the Guard API key so the gateway can call the AI Guardrails "
        "service.",
        ["Check Point Portal > AI Security > AI Guardrails > Settings > API Access > Guard API "
         "keys > Create (64 hex characters; a Platform API key will not work)",
         Step("CLI: aiguard setup asks for it (hidden input) or --lakera-key-env <VARIABLE>; "
              "web console: Configure > API key", web="Enter it on Configure > API key")]),
}


class _Context(object):
    """Template variables; resolvers run on first use (so a layer is looked up only
    when an included step needs it) and their result is cached."""

    def __init__(self) -> None:
        self.values: Dict[str, Any] = {}
        self.resolvers: Dict[str, Callable[[], Any]] = {}

    def set(self, name: str, value: Any) -> None:
        self.values[name] = value
        self.resolvers.pop(name, None)

    def lazy(self, name: str, fn: Callable[[], Any]) -> None:
        self.values.pop(name, None)
        self.resolvers[name] = fn

    def has(self, name: str) -> bool:
        return name in self.values or name in self.resolvers

    def peek(self, name: str) -> Any:
        """The value if already known/resolved (never runs a resolver)."""
        return self.values.get(name)

    def get(self, name: str) -> Any:
        if name in self.values:
            return self.values[name]
        fn = self.resolvers.pop(name, None)
        if fn is None:
            raise KeyError(name)
        value = fn()
        self.values[name] = value
        return value


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(v) for v in value)
    if isinstance(value, dict):
        return _canonical(value)
    return str(value)


class _Renderer(object):
    def __init__(self, ctx: _Context, secrets: Dict[str, str], where: str) -> None:
        self.ctx = ctx
        self.secrets = secrets
        self.where = where
        self.used_secrets: List[str] = []

    def _lookup(self, name: str, display: bool) -> Any:
        if name.startswith("secret:"):
            key = name[len("secret:"):]
            value = self.secrets.get(key)
            if not value:
                what, why, fix = _SECRET_HELP.get(key, (
                    "The secret '%s' is required for this plan" % key,
                    "The template step '%s' needs it." % self.where,
                    ["Enter it, then build the plan again"]))
                raise PlanError(what, code="plan.missing_secret", why=why, fix=fix,
                                state="Nothing was changed.", details={"step": self.where})
            if key not in self.used_secrets:
                self.used_secrets.append(key)
            _redact.register_secret(value)
            return _redact.mask_secret(value) if display else value
        try:
            value = self.ctx.get(name)
        except KeyError:
            raise PlanError("The template uses an unknown variable {%s}" % name,
                            code="plan.template",
                            why="Step '%s' refers to a variable that aiguard does not define."
                                % self.where,
                            fix=["Check the template: known variables are %s"
                                 % ", ".join(sorted(set(self.ctx.values) | set(self.ctx.resolvers)))],
                            state="Nothing was changed.") from None
        if value is None or (isinstance(value, str) and not value.strip()):
            what, why, fix = _VAR_HELP.get(name, (
                "No value for {%s}" % name,
                "Step '%s' needs it, and it could not be determined." % self.where,
                ["Check the plan options and try again"]))
            raise PlanError(what, code="plan.missing_value", why=why, fix=fix,
                            state="Nothing was changed.", details={"variable": name})
        return copy.deepcopy(value)

    def render(self, obj: Any, display: bool = False) -> Any:
        if isinstance(obj, str):
            m = _VAR_RE.fullmatch(obj)
            if m:
                return self._lookup(m.group(1), display)
            return _VAR_RE.sub(lambda mm: _text(self._lookup(mm.group(1), display)), obj)
        if isinstance(obj, dict):
            out: Dict[str, Any] = {}
            for k, v in obj.items():
                key = self.render_key(k)
                out[key] = self.render(v, display)
            return out
        if isinstance(obj, list):
            return [self.render(v, display) for v in obj]
        return copy.deepcopy(obj)

    def render_key(self, key: Any) -> str:
        if not isinstance(key, str):
            return str(key)
        if "{secret:" in key:
            raise PlanError("A template key may not contain a secret", code="plan.template",
                            why="Step '%s' uses {secret:...} in a field name." % self.where,
                            state="Nothing was changed.")
        value = self.render(key)
        return value if isinstance(value, str) else _text(value)


def render_value(obj: Any, variables: Dict[str, Any], secrets: Optional[Dict[str, str]] = None,
                 *, display: bool = False) -> Any:
    """Render a template fragment with plain ``variables`` (for tests and tools)."""
    ctx = _Context()
    for k, v in (variables or {}).items():
        ctx.set(k, v)
    return _Renderer(ctx, dict(secrets or {}), "value").render(obj, display)


def _when_ok(when: Any, flags: Dict[str, bool]) -> bool:
    if when is None:
        return True
    items = when if isinstance(when, list) else [when]
    for w in items:
        neg = w.startswith("!")
        value = bool(flags.get(w.lstrip("!")))
        if value == neg:
            return False
    return True
