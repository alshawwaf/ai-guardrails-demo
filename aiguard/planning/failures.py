"""Explain what failed while applying or rolling back, and what to do next."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .. import gateways as _gateways
from ..errors import AiguardError, MgmtApiError, PlanError
from ..mgmt import failing_rule
from ..steps import Step, rollback_action, web_form
from .common import _outcome_unknown
from .model import Plan, PlanStep

_RUN_SCRIPT_PERMISSION = ("SmartConsole > Manage & Settings > Permissions & Administrators > "
                          "Permission Profiles > (profile) > Gateways: Run One Time Script")

_INSTALL_DETAILS_HINT = ("In SmartConsole > Install Policy details, both Access Control and "
                         "Threat Prevention must say Succeeded")


def _read_only_fix(client: Any) -> List[str]:
    fix = ["Use an administrator whose permission profile is Read/Write and may edit and "
           "install the policy (SmartConsole > Manage & Settings > Permissions & "
           "Administrators > Permission Profiles), then connect again"]
    standby = ("This management server is the Standby member of Management High Availability "
               "(its sessions are read-only): connect to the Active server")
    if getattr(client, "standby", None) is True:
        return [standby] + fix
    return fix + ["If this is the Standby server of Management High Availability, connect to "
                  "the Active server"]


def _same_ip_warning(err: Any) -> bool:
    text = " ".join(str(x or "") for x in (getattr(err, "server_said", None),
                                           getattr(err, "what", None))).lower()
    return "same ip address" in text or "same ip" in text


def _after_discard_fix(fix: Iterable[str], again: str) -> List[str]:
    """Fix steps after aiguard discarded the session: steps that speak of the still-open
    session ("publish again", "View Sessions shows this session") no longer apply."""
    out = [f for f in fix if not re.search(r"(?i)publish again|shows this session|discard the "
                                            r"session", f)]
    text = "Then %s: %s discarded this session's unpublished changes, so nothing is left to publish"
    out.append(Step(text % (again, "aiguard"), web=text % (web_form(again), "AI Guard")))
    return out


def _not_discarded(client: Any, changed: Iterable[PlanStep]) -> str:
    """What is left on the server when the session ended before it could be discarded."""
    name = getattr(client, "_session_opts", {}).get("session_name") or "aiguard-demo"
    return ("aiguard could not discard this session's unpublished changes (%s) because the "
            "management session ended: SmartConsole > Manage & Settings > Sessions > View "
            "Sessions: discard the session %s." % (", ".join(s.id for s in changed), name))


_PART_LABEL = {"access": "Access Control", "threat_prevention": "Threat Prevention"}


def _install_outcome(client: Any, gateway: str, step: PlanStep, err: AiguardError, log: Any, *,
                     access_carries_https: bool = False) -> Tuple[Dict[str, str], str]:
    """Per policy type, what a failed / uncertain install left on the gateway, and the
    sentence that says so. The gateway's installation dates (``show-gateways-and-servers``)
    are compared with the task's start time; when they cannot be read the status is
    ``unknown``."""
    parts = [k for k, on in (("access", step.payload.get("access")),
                             ("threat_prevention", step.payload.get("threat-prevention", True)))
             if on]
    details = getattr(err, "details", None) or {}
    start = details.get("start_posix")
    code = getattr(err, "code", None)
    status: Dict[str, str] = {k: "unknown" for k in parts}
    facts: Dict[str, Any] = {}
    if code == "mgmt.task_failed" and getattr(client, "logged_in", True):
        try:
            pol = _gateways.policy_state(client, gateway, log=log)
        except AiguardError as exc:
            pol = None
            log.info("plan", "could not re-read the installed policy", gateway=gateway,
                     error=exc.what)
        if pol is not None:
            facts = _gateways.policy_facts(pol)
            for k in parts:
                at = facts.get("%s_policy_installed_at" % ("threat" if k == "threat_prevention"
                                                            else "access"))
                if at is not None and start is not None:
                    status[k] = "installed" if at >= start else "not installed"
    access_note = " (which carries the HTTPS Inspection settings)" if access_carries_https else ""

    def previous(k: str) -> str:
        kind = "threat" if k == "threat_prevention" else "access"
        date = facts.get("%s_policy_installation_date" % kind)
        return "its previous %s policy%s%s" % (_PART_LABEL[k], access_note if k == "access" else "",
                                               " (installed %s)" % date if date else "")

    if code == "mgmt.task_timeout":
        text = ("The install on %s was still running when aiguard stopped waiting: it may still "
                "finish. Check SmartConsole > Tasks (bottom left) and the Install Policy details."
                % gateway)
    elif _outcome_unknown(err) and code != "mgmt.task_failed":
        text = ("The connection was lost while the policy was being installed on %s: it may or "
                "may not have been installed. Check SmartConsole > Tasks (bottom left)." % gateway)
    elif code == "mgmt.task_failed":
        done = [k for k in parts if status[k] == "installed"]
        missing = [k for k in parts if status[k] == "not installed"]
        if done and missing:
            text = ("%s was installed on %s; %s was NOT installed: the gateway keeps enforcing %s "
                    "until an install succeeds. %s." % (
                        " and ".join(_PART_LABEL[k] for k in done), gateway,
                        " and ".join(_PART_LABEL[k] for k in missing),
                        " and ".join(previous(k) for k in missing), _INSTALL_DETAILS_HINT))
        elif missing and not done:
            text = ("Nothing was installed on %s: the gateway keeps enforcing %s until an install "
                    "succeeds." % (gateway, " and ".join(previous(k) for k in missing)))
        elif done and not missing and len(done) == len(parts):
            text = ("The install task on %s reported a failure, but the gateway shows the policy "
                    "as installed; check the Install Policy details in SmartConsole." % gateway)
        elif str(details.get("status") or "") == "partially succeeded":
            text = ("Part of the policy may be installed on %s (the task partially succeeded): "
                    "the gateway may still enforce its previous policy for the part that failed. "
                    "%s." % (gateway, _INSTALL_DETAILS_HINT))
        else:
            if not done:
                status = dict.fromkeys(parts, "not installed")
            text = ("The policy was not installed on %s: the gateway keeps enforcing its previous "
                    "policy until an install succeeds." % gateway)
    else:
        status = dict.fromkeys(parts, "not installed")
        text = "The policy was not installed on %s." % gateway
    return status, text


def _not_ours_fix(err: AiguardError, plan: Plan, rid: Optional[str]) -> None:
    """When install verification names a rule the kit did not create, say so: rolling the
    demo back would hit the same error."""
    rule = failing_rule(err.server_said)
    if not rule:
        return
    ours = {str(s.payload.get("name") or "").lower() for s in plan.steps
            if s.command in ("add-threat-rule", "set-threat-rule", "add-https-rule", "set-https-rule")
            and isinstance(s.payload, dict)}
    if rule["name"] and rule["name"].lower() in ours:
        return
    what = "rule %s%s in layer %s" % (rule["number"], " (%s)" % rule["name"] if rule["name"] else "",
                                      rule["layer"])
    err.fix = ["The failing %s was not created by AI Guard Demo Kit: it is an existing rule in "
               "that layer. Fix it in SmartConsole > Security Policies, publish, then install "
               "again" % what] + [f for f in err.fix]
    if rid:
        effect = " removes the demo objects but does not fix " + what
        err.fix.append(Step("Rolling back the demo (aiguard rollback %s)" % rid + effect,
                            web='Rolling back the demo ("Roll back %s" on Approve and install)'
                                % rid + effect,
                            action=rollback_action(rid)))


def _is_permission_error(exc: AiguardError) -> bool:
    if isinstance(exc, MgmtApiError) and (exc.api_code == "generic_err_permission_denied"
                                          or exc.code == "mgmt.permission_denied"):
        return True
    text = " ".join(str(x or "") for x in (exc.what, exc.server_said, exc.why)).lower()
    return "permission" in text or "not authorized" in text or "not allowed" in text


def _script_error(plan: Plan, step: PlanStep, exc: AiguardError, rid: Optional[str], *,
                  installed: bool, undoing: bool = False, unknown: bool = False) -> PlanError:
    perm = _is_permission_error(exc)
    moderation = step.id.endswith("moderation")
    if undoing:
        what = ("Content moderation is still on" if moderation
                else "Could not undo: %s" % (step.describe or step.id))
    elif unknown:
        what = ("Content moderation may or may not be on (the script result is unknown)"
                if moderation else "%s: result unknown" % (step.describe or step.id))
    else:
        what = ("Content moderation was not turned on" if moderation
                else "%s did not complete" % (step.describe or step.id))
    if perm:
        why = ("The administrator's permission profile does not allow running scripts on gateways "
               "(Run One Time Script), so the management server refused run-script.")
        fix = [_RUN_SCRIPT_PERMISSION, "Publish, then run this step again"]
    else:
        why = "The gateway script did not finish. " + (exc.why or "")
        fix = [f for f in exc.fix if f]
    if step.manual_steps:
        fix.append("Or do it by hand:")
        fix.extend(step.manual_steps)
    if undoing:
        state = "The other undo steps ran; only this gateway setting is left."
    elif unknown:
        state = ("Everything else was applied%s. The gateway script was sent but its result is "
                 "unknown; the rollback point includes turning it off again."
                 % (" and installed on %s" % plan.gateway if installed else ""))
        if rid:
            state += " Undo everything: aiguard rollback %s" % rid
    else:
        state = ("Everything else was applied%s; only this gateway setting is missing."
                 % (" and installed on %s" % plan.gateway if installed else ""))
        if rid:
            state += " Undo everything: aiguard rollback %s" % rid
    return PlanError(what.strip(), code="plan.script_permission" if perm else "plan.script_failed",
                     server_said=exc.server_said or exc.what, why=why.strip(), fix=fix, state=state,
                     details={"step": step.id, "cause_code": exc.code,
                              "api_code": getattr(exc, "api_code", None)})
