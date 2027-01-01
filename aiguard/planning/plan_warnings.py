"""Warnings the user reads before approving a plan."""

from __future__ import annotations

from typing import Any, Optional, Sequence

from ..state import DONE_STATUSES
from ..steps import Step
from .changes import _SETTING_NAMES, _shown
from .model import PlanStep
from .options import _NAME_FIELDS
from .render import _Context


def _recorded_uids(state: Any, server: str, domain: Optional[str]) -> set:
    """UIDs of the kit objects that rollback points in this state file still cover."""
    out = set()
    for point in state.list_rollbacks():
        if (point.get("status") in DONE_STATUSES or point.get("server") != server
                or (point.get("domain") or "").lower() != (domain or "").lower()):
            continue
        out.update(str(o["uid"]) for o in point.get("objects") or []
                   if isinstance(o, dict) and o.get("uid"))
    return out


_RENAME_FLAGS = {"profile": "--profile-name", "rule": "--rule-name"}


def _take_over_warning(step: PlanStep, current: dict) -> str:
    """The kit recognises its objects by their comment, and everybody's copy of the kit
    writes the same one: say that this object is probably a colleague's."""
    name = step.payload.get("name") or current.get("name")
    who = (current.get("meta-info") or {}).get("last-modifier")
    parts = ["%s already exists. It was made with AI Guard Demo Kit, but there is no record of "
             "it on this computer, so it may belong to a colleague%s."
             % (name, " (last changed by %s)" % who if who else "")]
    if step.action == "update":
        changes = ["%s %s -> %s" % (_SETTING_NAMES.get(c["setting"], c["setting"]),
                                    _shown(c["before"]), _shown(c["after"]))
                   for c in step.changes if c["before"] is not None]
        if step.secret_keys:
            changes.append("the API key")
        parts.append("This plan changes it: %s." % ", ".join(changes) if changes else
                     "This plan writes the same settings again.")
    parts.append("Rollback deletes it.")
    if step.id in _RENAME_FLAGS:
        flag = _RENAME_FLAGS[step.id]
        text = " ".join(parts + ["To leave it alone, choose another "])
        return Step(text + "name: %s" % flag,
                    web=text + '"%s" on Configure' % _NAME_FIELDS[flag])
    return " ".join(parts)


_BLADES = (("ips", "IPS"), ("anti-bot", "Anti-Bot"), ("anti-virus", "Anti-Virus"),
           ("threat-emulation", "Threat Emulation"), ("threat-extraction", "Threat Extraction"))


def _lost_protection(steps: Sequence[PlanStep], ctx: _Context, gateway: str, *,
                     everything: bool) -> Optional[str]:
    """Warning for a threat rule whose profile turns blades off, or None. Threat Prevention
    uses the first rule of a layer that matches, and the demo rule goes to the top."""
    profile = next((s for s in steps if (s.command or "").endswith("-threat-profile")), None)
    if profile is None or not any((s.command or "").endswith("-threat-rule") for s in steps):
        return None
    off = [label for key, label in _BLADES if profile.payload.get(key) is False]
    blades = " and ".join([", ".join(off[:-1]), off[-1]]) if len(off) > 1 else "".join(off)
    layer, name = ctx.peek("threat_layer"), profile.payload.get("name")
    if not off:
        return ("Your own rules in %s no longer apply to traffic through %s until you roll back: "
                "the demo rule is the first rule, its scope is Any, and it uses the profile %s. "
                "Use scope Any only on a lab gateway; otherwise limit the rule to this computer."
                % (layer, gateway, name)) if everything else None
    if everything:
        return ("All traffic through %s loses %s, and your own rules in %s no longer apply to "
                "it, until you roll back: the demo rule is the first rule, its scope is Any, and "
                "its profile %s turns these protections off. Use scope Any only on a lab gateway; "
                "otherwise limit the rule to this computer." % (gateway, blades, layer, name))
    return ("Until you roll back, %s will not protect %s: the demo rule is the first rule in %s, "
            "and its profile %s turns these protections off."
            % (blades, ctx.peek("protected_scope"), layer, name))


def _inspect_everything(steps: Sequence[PlanStep], ctx: _Context, gateway: str) -> Optional[str]:
    """Warning for an HTTPS Inspection rule for all traffic at the top of its layer, or None."""
    if not any((s.command or "").endswith("-https-rule") for s in steps):
        return None
    return ("%s will inspect all HTTPS traffic until you roll back: the demo rule is the first "
            "rule in %s and its source is Any, so your own rules there, including Bypass rules, "
            "no longer apply. Computers that do not trust the outbound CA will see certificate "
            "errors. Use scope Any only on a lab gateway." % (gateway, ctx.peek("https_layer")))


def _blade_text(payload: dict) -> str:
    """"IPS on, Threat Emulation off" ... for the protections a threat profile sets."""
    return ", ".join("%s %s" % (label, _shown(payload[key])) for key, label in _BLADES
                     if isinstance(payload.get(key), bool))
