"""The plan itself: options, steps, the plan id and the result of applying it."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .. import redact as _redact
from ..errors import AiguardError

THREAT_TRACKS = ("None", "Log", "Alert", "Mail", "SNMP trap", "User Alert 1", "User Alert 2",
                 "User Alert 3")

ProgressCb = Callable[[str, str, Optional[int], str], None]


@dataclass
class PlanOptions:
    """What to build. ``scope``: ``"client"`` (host object for ``client_ip``; the
    default, limits the demo to this computer), ``"any"`` or an existing object name."""

    gateway: str
    package: Optional[str] = None
    template: str = "ai-agent-security"
    profile_name: str = "AIGuard-Demo"
    rule_name: str = "AI Guard Demo"
    track: str = "Log"
    scope: str = "client"
    client_ip: Optional[str] = None
    moderation: bool = False
    lakera_project_id: Optional[str] = None
    install: bool = True
    add_https_rule: bool = False


@dataclass
class PlanStep:
    """One step. ``payload`` holds real secret values (memory only, never shown or
    logged); everything user-facing uses ``display_payload``.

    ``action``: ``"add"`` | ``"update"`` | ``"manual"`` | ``"publish"`` | ``"install"``,
    plus ``"script"`` (a gateway script that will run), ``"none"`` (already in place,
    nothing to do) and, in rollbacks, ``"delete"``.
    ``status``: ``"pending"`` -> ``"running"`` -> ``"done"`` | ``"failed"`` |
    ``"skipped"`` | ``"manual"`` (manual steps are never reported as done).
    """

    id: str
    kind: str
    command: Optional[str]
    describe: str
    payload: dict = field(repr=False)
    display_payload: dict
    rollback: Optional[dict]
    manual_steps: List[str]
    action: str
    status: str = "pending"
    message: str = ""
    ms: int = 0
    result_uid: Optional[str] = None
    existing_uid: Optional[str] = None      # uid of the object found by the exists probe
    exists: Optional[dict] = None           # rendered read-only probe {"command", "payload"}
    secret_keys: List[str] = field(default_factory=list)   # names of secrets in payload
    # What an update or set changes: [{"setting", "before", "after"}]; before None: unknown.
    changes: List[dict] = field(default_factory=list)
    # A gateway script sent first, which only reads the settings the step changes.
    read_first: Optional[dict] = None
    taken_over: bool = False                # a kit object this computer did not record

    def to_dict(self) -> dict:
        """Display-safe (no secrets)."""
        rb = None
        if self.rollback:
            rb = {"command": self.rollback.get("command"),
                  "payload": self.rollback.get("payload"),
                  "describe": self.rollback.get("describe")}
        return _redact.redact_obj({
            "id": self.id, "kind": self.kind, "command": self.command, "describe": self.describe,
            "action": self.action, "display_payload": self.display_payload, "rollback": rb,
            "manual_steps": list(self.manual_steps), "status": self.status,
            "message": self.message, "ms": self.ms, "result_uid": self.result_uid,
            "existing_uid": self.existing_uid, "secret_keys": list(self.secret_keys),
            "changes": [dict(c) for c in self.changes], "taken_over": self.taken_over,
        })


@dataclass
class Plan:
    """A rendered, reviewable plan. ``plan_id`` is the first 12 hex characters of the
    sha256 of the canonical JSON of server, domain, gateway, package, template and each
    step's id / kind / action / command / display payload (see :func:`compute_plan_id`)."""

    plan_id: str
    server: str
    domain: Optional[str]
    gateway: str
    package: str
    threat_layer: Optional[str]
    steps: List[PlanStep]
    warnings: List[str]
    created_at: str
    template: str = "ai-agent-security"
    title: str = ""
    https_layer: Optional[str] = None
    protected_scope: Optional[str] = None
    client_host_name: Optional[str] = None
    field_variant: Optional[str] = None
    is_cluster: bool = False
    install_access: bool = False
    install_threat_prevention: bool = True
    gateway_uid: Optional[str] = None       # finds the server again under another address
    options: Dict[str, Any] = field(default_factory=dict)

    def step(self, step_id: str) -> Optional[PlanStep]:
        for s in self.steps:
            if s.id == step_id:
                return s
        return None

    def api_calls(self) -> List[dict]:
        """The calls :func:`apply_plan` will make, display-safe:
        ``[{"step", "command", "payload"}]`` (manual and already-in-place steps are left out)."""
        out = []
        for s in self.steps:
            if not s.command or s.action in ("manual", "none"):
                continue
            if s.read_first:
                out.append({"step": s.id, "command": s.command, "payload": s.read_first})
            out.append({"step": s.id, "command": s.command, "payload": s.display_payload})
        return _redact.redact_obj(out)

    def forget_secrets(self) -> None:
        """Replace the secret values in this plan by their masked form (the plan can then no
        longer be applied)."""
        self._secrets = {}  # type: ignore[attr-defined]
        for s in self.steps:
            if s.secret_keys:
                s.payload = copy.deepcopy(s.display_payload)

    def uses_secret(self, name: str, value: Optional[str]) -> bool:
        """True when the plan was built with this value of the secret ``name``."""
        return bool(value) and (getattr(self, "_secrets", None) or {}).get(name) == value

    @property
    def published(self) -> bool:
        """True once :func:`apply_plan` published this plan (it then refuses to run it
        again: build a new plan)."""
        return bool(getattr(self, "_published", False))

    def to_dict(self) -> dict:
        """Display-safe (no secrets). ``published``: see :attr:`published`."""
        counts: Dict[str, int] = {}
        for s in self.steps:
            counts[s.action] = counts.get(s.action, 0) + 1
        return _redact.redact_obj({
            "plan_id": self.plan_id, "published": self.published,
            "server": self.server, "domain": self.domain,
            "gateway": self.gateway, "package": self.package, "threat_layer": self.threat_layer,
            "https_layer": self.https_layer, "template": self.template, "title": self.title,
            "protected_scope": self.protected_scope, "client_host_name": self.client_host_name,
            "field_variant": self.field_variant, "is_cluster": self.is_cluster,
            "created_at": self.created_at, "warnings": list(self.warnings),
            "install": {"access": self.install_access,
                        "threat_prevention": self.install_threat_prevention},
            "options": self.options, "counts": counts,
            "steps": [s.to_dict() for s in self.steps], "api_calls": self.api_calls(),
        })


@dataclass
class ApplyResult:
    """Outcome of :func:`apply_plan` or :func:`rollback`. ``error`` carries the five
    user-facing fields; ``message`` is a one-line summary (also when ``ok``)."""

    ok: bool
    plan_id: str
    rollback_id: Optional[str]
    steps: List[PlanStep]
    error: Optional[AiguardError]
    published: bool
    installed: bool
    message: str = ""
    warnings: List[str] = field(default_factory=list)
    moderation_enabled: Optional[bool] = None
    kind: str = "apply"   # "apply" | "rollback"
    # Per policy type after an install attempt: {"access"|"threat_prevention":
    # "installed" | "not installed" | "unknown"} (only the parts that were installed).
    install_status: Optional[Dict[str, str]] = None
    # Steps the user must finish by hand (e.g. a gateway script the administrator may not
    # run): five-field error dicts, shown as warnings; they do not make ``ok`` False.
    notices: List[dict] = field(default_factory=list)
    # Rollback only: False when something is left (an object in use, a policy that was not
    # installed) and the same id has to be rolled back again. ``ok`` stays True.
    complete: bool = True

    @property
    def state_text(self) -> str:
        """What changed / what is left (the error's ``state`` when there is one)."""
        if self.error is not None and self.error.state:
            return self.error.state
        return self.message

    def to_dict(self) -> dict:
        return _redact.redact_obj({
            "ok": self.ok, "complete": self.ok and self.complete, "kind": self.kind,
            "plan_id": self.plan_id,
            "rollback_id": self.rollback_id, "published": self.published,
            "installed": self.installed, "message": self.message,
            "state": self.state_text, "warnings": list(self.warnings),
            "moderation_enabled": self.moderation_enabled,
            "install_status": dict(self.install_status) if self.install_status else None,
            "notices": [dict(n) for n in self.notices],
            "steps": [s.to_dict() for s in self.steps],
            "error": self.error.to_dict() if self.error is not None else None,
        })


def client_host_name(ip: str) -> str:
    """``"192.0.2.50"`` -> ``"aiguard-client-192-0-2-50"`` (IPv6 ``:`` become ``-`` too)."""
    return "aiguard-client-" + str(ip).strip().replace(".", "-").replace(":", "-")


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_plan_id(plan: Plan) -> str:
    """sha256 of the canonical JSON of what the plan will do, first 12 hex characters. The values
    a change replaces belong to it: they are part of what the user reads and approves."""
    data = {
        "server": plan.server, "domain": plan.domain, "gateway": plan.gateway,
        "package": plan.package, "template": plan.template,
        "steps": [{"id": s.id, "kind": s.kind, "action": s.action, "command": s.command,
                   "payload": s.display_payload, "changes": s.changes} for s in plan.steps],
    }
    return hashlib.sha256(_canonical(data).encode("utf-8")).hexdigest()[:12]
