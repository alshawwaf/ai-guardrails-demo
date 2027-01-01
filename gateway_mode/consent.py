"""What the user agrees to before a plan or a rollback runs.

The text is built here from the plan, so it always describes the change that will run. The
pages show ``text`` (what happens, one sentence each) and ``checkbox`` (the sentence next to
the box that is sent as ``acknowledge``)."""

from __future__ import annotations

from typing import Any, Dict, List, Sequence

ACCESS = "Access Control"
THREAT = "Threat Prevention"


def _list(names: Sequence[str]) -> str:
    return " and ".join(names)


def _count(number: int, noun: str) -> str:
    return "%d %s%s" % (number, noun, "" if number == 1 else "s")


def _policy_types(access: Any, threat: Any) -> List[str]:
    return [name for name, on in ((ACCESS, access), (THREAT, threat)) if on]


def _others(types: Sequence[str], package: Any, gateway: Any) -> str:
    return ("The installation also puts every other published change to the %s policy of %s on "
            "%s, including changes other administrators published but did not install yet."
            % (_list(types), package, gateway))


def _consent(sentences: List[str], checkbox: str, types: List[str], others: str, *,
             gateway: Any, package: Any, changes: int) -> Dict[str, Any]:
    if others:
        sentences = sentences + [others]
    return {"text": sentences, "checkbox": checkbox, "gateway": gateway, "package": package,
            "policy_types": types, "changes": changes, "installs": bool(types),
            "other_changes": others or None}


def plan_consent(plan: Dict[str, Any]) -> Dict[str, Any]:
    """The consent for ``Plan.to_dict()``."""
    gateway, package = plan.get("gateway"), plan.get("package")
    steps = [s for s in plan.get("steps") or [] if isinstance(s, dict)]
    changes = [s for s in steps if s.get("kind") in ("add", "set")
               and s.get("action") not in ("none", "manual")]
    scripts = [s for s in steps if s.get("kind") == "script"
               and s.get("action") not in ("none", "manual")]
    manual = [s for s in steps if s.get("action") == "manual"]
    types = (_policy_types(plan["install"]["access"], plan["install"]["threat_prevention"])
             if any(s.get("kind") == "install" for s in steps) else [])
    text = ["%s in policy package %s on %s %s published."
            % (_count(len(changes), "change"), package, plan.get("server"),
               "is" if len(changes) == 1 else "are")]
    if types:
        text.append("The %s policy of %s is installed on gateway %s."
                    % (_list(types), package, gateway))
    else:
        text.append("No policy is installed. The published changes take effect on %s with the "
                    "next policy installation." % gateway)
    if scripts:
        text.append("%s on gateway %s." % ("%s run%s" % (
            _count(len(scripts), "script"), "s" if len(scripts) == 1 else ""), gateway))
    if manual:
        text.append("%s must be done by hand afterwards." % _count(len(manual), "step"))
    checkbox = ("I understand that this publishes changes and installs the %s policy on %s."
                % (_list(types), gateway) if types else
                "I understand that this publishes changes and installs no policy.")
    return _consent(text, checkbox, types, _others(types, package, gateway) if types else "",
                    gateway=gateway, package=package, changes=len(changes))


def rollback_consent(point: Dict[str, Any], *, install: bool = True) -> Dict[str, Any]:
    """The consent for one rollback point of ``Session.status()``, with or without the
    installation of the policy afterwards."""
    gateway, package = point.get("gateway"), point.get("package")
    undo = [u for u in point.get("undo") or [] if isinstance(u, dict)]
    scripts = [u for u in undo if u.get("command") == "run-script"]
    changes = len(undo) - len(scripts)
    text = []
    if changes:
        text.append("%s on the management server %s undone and published."
                    % (_count(changes, "change"), "is" if changes == 1 else "are"))
    if scripts:
        text.append("%s on gateway %s."
                    % (_count(len(scripts), "script") + (" runs" if len(scripts) == 1 else " run"),
                       gateway))
    if not undo:
        text.append("Nothing is left to undo on the management server.")
    installs = point.get("install") or {}
    types = (_policy_types(installs.get("access"), installs.get("threat_prevention", True))
             if install else [])
    act = "removes the changes" if undo else "finishes the rollback"
    if types:
        text.append("The %s policy of %s is installed on gateway %s."
                    % (_list(types), package, gateway))
        checkbox = ("I understand that this %s and installs the %s policy on %s."
                    % (act, _list(types), gateway))
    else:
        text.append("No policy is installed. Gateway %s goes on enforcing the policy it has now "
                    "until the next policy installation." % gateway)
        checkbox = "I understand that this %s and installs no policy." % (
            act if undo else "changes nothing")
    return _consent(text, checkbox, types, _others(types, package, gateway) if types else "",
                    gateway=gateway, package=package, changes=len(undo))


def with_consent(plan: Any) -> Any:
    """``Plan.to_dict()`` plus ``consent`` (None stays None)."""
    return dict(plan, consent=plan_consent(plan)) if isinstance(plan, dict) else plan
