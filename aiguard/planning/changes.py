"""Compare an object with the planned payload and keep the values to restore."""

from __future__ import annotations

import copy
from typing import Any, Dict, Iterable, List, Tuple

from .. import gateways as _gateways
from ..errors import AiguardError
from .model import PlanStep
from .render import _text


def _merge(base: dict, extra: dict) -> dict:
    """Deep merge (``extra`` wins) for nested payload fields."""
    out = dict(base)
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _update_payload(payload: dict) -> dict:
    """For set-* commands: ``name`` stays the identifier. A rule goes back to its place and is
    enabled again: someone may have moved it down or switched it off since."""
    out = dict(payload)
    out.pop("set-if-exists", None)
    if "position" in out:
        out["new-position"] = out.pop("position")
        out["enabled"] = True
    return out


def _rule_place(client: Any, rule: dict, show_rule: dict) -> Any:
    """"top" when ``rule`` is the first one of its layer, else its number; None when the
    server does not say. ``show_rule``: the command and payload that show the rule."""
    command = str(show_rule.get("command")) + "base"
    try:
        reply = client.call(command, {"name": (show_rule.get("payload") or {}).get("layer"), "limit": 1})
    except AiguardError:
        return None
    first = next(iter(reply.get("rulebase") or []), {})
    while isinstance(first, dict) and "rulebase" in first:      # a section
        first = next(iter(first["rulebase"] or []), {})
    if not first.get("uid"):
        return None
    return "top" if first["uid"] == rule.get("uid") else rule.get("rule-number") or "not at the top"


def _already_set(current: dict, payload: dict, _top: bool = True) -> bool:
    for key, value in payload.items():
        if _top and key in ("name", "uid", "layer"):
            continue
        if isinstance(value, dict):
            sub = current.get(key) if isinstance(current, dict) else None
            if not isinstance(sub, dict) or not _already_set(sub, value, False):
                return False
            continue
        if isinstance(value, list):
            return False
        if not isinstance(current, dict) or current.get(key) != value:
            return False
    return True


# What the payload fields are called in text for people.
_SETTING_NAMES = {
    "enable-https-inspection": "HTTPS Inspection",
    "https-inspection.deployment-mode": "deployment mode",
    "ip-address": "address", "ipv4-address": "address", "ipv6-address": "address",
    "ai-agent-security": "AI Agent Security", "ai-guard": "AI Agent Security",
    "ai-agent-security-settings.project-id": "project",
    "ai-guard-settings.project-id": "project",
    "ips": "IPS", "anti-bot": "Anti-Bot", "anti-virus": "Anti-Virus",
    "threat-emulation": "Threat Emulation", "threat-extraction": "Threat Extraction",
    "action": "profile", "protected-scope": "scope", "install-on": "install on",
    "new-position": "position", "enabled": "rule enabled",
}


def _shown(value: Any) -> str:
    """A setting's value in words."""
    if value is None:
        return "unknown"
    if isinstance(value, bool):
        return "on" if value else "off"
    return _text(value)


def _settings_text(pairs: Iterable[Tuple[str, str]]) -> str:
    return ", ".join("%s %s" % (_SETTING_NAMES.get(name, name), text) for name, text in pairs)


def _comparable(value: Any) -> Any:
    """Objects as the server shows them -> their names, as a payload writes them."""
    if isinstance(value, list):
        names = sorted(str(_comparable(v)) for v in value)
        return names[0] if len(names) == 1 else names
    if isinstance(value, dict):
        return _gateways.object_name(value) or value
    return value


def _changes(current: dict, payload: dict, _prefix: str = "") -> List[dict]:
    """``[{"setting", "before", "after"}]`` for each field of ``payload`` that differs from
    ``current`` (the object as the server shows it). ``before`` None: not in the reply."""
    out: List[dict] = []
    for key, value in payload.items():
        if not _prefix and key in ("name", "uid", "layer", "comments"):
            continue
        if isinstance(value, dict):
            sub = current.get(key)
            out.extend(_changes(sub if isinstance(sub, dict) else {}, value, _prefix + key + "."))
            continue
        before = current.get(key)
        if key == "ip-address" and before is None:      # shown as ipv4-address / ipv6-address
            before = current.get("ipv4-address") or current.get("ipv6-address")
        if before is None or _comparable(before) != _comparable(value):
            out.append({"setting": _prefix + key, "before": _comparable(before),
                        "after": _comparable(value)})
    return out


def _restore_for(step: PlanStep, current: dict) -> dict:
    """The rollback of a ``set`` step: write back the values the server had when the plan was
    built, and only for the settings the plan changes. (The template cannot know them: a
    fixed "off" turned HTTPS Inspection off on gateways that had it on before the demo.)

    ``unknown`` lists settings the server did not report; rollback leaves those alone."""
    base = step.rollback or {}
    payload: Dict[str, Any] = {"name": step.payload.get("name")}
    known = [c for c in step.changes if c["before"] is not None]
    for change in known:
        *parents, leaf = change["setting"].split(".")
        target = payload
        for part in parents:
            target = target.setdefault(part, {})
        target[leaf] = copy.deepcopy(change["before"])
    describe = str(base.get("describe") or "Undo " + step.id)
    if known:
        describe += ": " + _settings_text((c["setting"], _shown(c["before"])) for c in known)
    return dict(base, payload=payload, describe=describe,
                unknown=[c["setting"] for c in step.changes if c["before"] is None])


def _not_restored(settings: Iterable[str], gateway: str) -> str:
    return ("Rollback cannot put this back on %s, because the management server did not say "
            "what it was before: %s."
            % (gateway, ", ".join(_SETTING_NAMES.get(s, s) for s in settings)))
