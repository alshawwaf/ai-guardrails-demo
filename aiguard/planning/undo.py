"""Roll back a rollback point, and say beforehand what that will do."""

from __future__ import annotations

import copy
import re
import time
from typing import Any, List, Optional

from .. import redact as _redact
from ..errors import AiguardError, MgmtApiError, PlanError
from ..state import PARTIAL_STATUS
from ..steps import Step, rollback_action
from .changes import _not_restored
from .common import (_NOT_FOUND, _call_and_wait, _emit, _is_ours, _log_err, _log_of, _now,
                     _outcome_unknown, _probe, _short, _state_or_default)
from .execute import (_apply_install, _apply_script, _forget_moderation, _manual_if_denied, _mark,
                      _settle_installs, _skip_rest)
from .failures import (_after_discard_fix, _install_outcome, _not_discarded, _read_only_fix,
                       _script_error)
from .model import ApplyResult, Plan, PlanStep, ProgressCb

_VALIDATION_CODES = ("err_validation_failed", "generic_err_validation_failed", "generic_error")
_IN_USE_RE = re.compile(r"(?i)\b(in use|is used by|used in|is referenced|still referenced)\b")


def undo_preview(point: dict) -> List[dict]:
    """What :func:`rollback` will do with a rollback point, in order: ``[{"step", "command",
    "describe", "note"}]``. ``note`` (text or None) is something to check first."""
    out = []
    for entry in reversed(point.get("objects") or []):
        if not isinstance(entry, dict):
            continue
        undo = entry.get("rollback") or {}
        note = None
        if entry.get("unknown"):
            note = _not_restored(entry["unknown"], str(point.get("gateway") or "the gateway"))
        elif entry.get("kind") == "set" and "before" not in entry:
            note = ("an earlier version of the kit made this rollback point and did not record "
                    "the setting from before the demo: check that this is what you want")
        elif entry.get("kind") == "script" and "before" in entry and not entry["before"]:
            note = "the setting from before the demo could not be read"
        elif entry.get("taken_over"):
            note = "existed before this plan and may belong to a colleague"
        out.append(_redact.redact_obj({
            "step": entry.get("step"), "command": undo.get("command"),
            "describe": entry.get("describe") or "Undo %s" % entry.get("step"), "note": note}))
    return out


def _nothing_to_restore(entry: dict) -> bool:
    """True for a changed setting whose earlier value is not known at all."""
    payload = (entry.get("rollback") or {}).get("payload") or {}
    return entry.get("kind") == "set" and bool(entry.get("unknown")) and not set(payload) - {"name"}


def rollback(client: Any, rollback_id: str, *, install: bool = True,
             progress_cb: Optional[ProgressCb] = None, log: Any = None,
             state: Any = None) -> ApplyResult:
    """Undo a rollback point: scripts (e.g. moderation off) and object changes in reverse
    order, publish, then install (Threat Prevention; plus Access Control when the plan
    installed it). Objects already gone are skipped with a note. When everything is undone
    the point is marked ``rolled-back``; running it again does nothing.

    When an object is still in use, or ``install`` is False (the gateway then goes on
    enforcing the demo policy), the point becomes ``rollback-partial``, keeps only what is
    left, and the same id can be rolled back again (``ApplyResult.complete`` is False)."""
    log = _log_of(client, log)
    state = _state_or_default(state)
    point = state.get_rollback(rollback_id)
    if point is None:
        known = [r.get("id") for r in state.list_rollbacks()]
        err = PlanError("No rollback point '%s'" % _short(str(rollback_id or ""), 20),
                        code="plan.rollback_not_found",
                        why="Rollback points are kept in %s; known ids: %s."
                            % (getattr(state, "path", "state.json"), ", ".join(map(str, known)) or "none"),
                        fix=[Step("aiguard rollback without an id undoes the latest change on this "
                                  "server",
                                  web="Approve and install lists the rollback points of this "
                                      "server"),
                             "Or remove the objects by hand in SmartConsole (their comments say "
                             "\"Created by AI Guard Demo Kit\")"],
                        state="Nothing was changed.")
        _log_err(log, err)
        raise err
    rid = str(point.get("id"))
    plan_id = str(point.get("plan_id") or "")
    status = str(point.get("status") or "")
    if status in ("rolled-back", "discarded"):
        msg = ("Rollback point %s was already rolled back%s. Nothing to do." % (
            rid, " on %s" % point.get("rolled_back_at") if point.get("rolled_back_at") else "")
            if status == "rolled-back" else
            "Nothing to roll back: the changes of %s were discarded and never published." % rid)
        log.info("plan", msg)
        return ApplyResult(ok=True, plan_id=plan_id, rollback_id=rid, steps=[], error=None,
                           published=False, installed=False, message=msg, kind="rollback")
    p_server = str(point.get("server") or "")
    c_server = str(getattr(client, "server", "") or "")
    p_dom = (point.get("domain") or "").lower() or None
    c_dom = (getattr(client, "domain", None) or "").lower() or None
    if (p_server and c_server and p_server.lower() != c_server.lower()) or (p_dom and p_dom != c_dom):
        err = PlanError("Rollback point %s belongs to another management server" % rid,
                        code="plan.rollback_wrong_server",
                        why="It was made on %s%s; this session is connected to %s%s." % (
                            p_server, " (domain %s)" % point.get("domain") if p_dom else "",
                            c_server, " (domain %s)" % getattr(client, "domain", None) if c_dom else ""),
                        fix=["Connect to %s%s and run the rollback again" % (
                            p_server, " domain %s" % point.get("domain") if p_dom else "")],
                        state="Nothing was changed.")
        _log_err(log, err)
        raise err

    entries = [e for e in reversed(point.get("objects") or []) if isinstance(e, dict)]
    steps: List[PlanStep] = []
    for e in entries:
        rb = e.get("rollback") or {}
        cmd = str(rb.get("command") or "")
        payload = copy.deepcopy(rb.get("payload") or {})
        if cmd.startswith("delete-") and e.get("uid"):
            payload.pop("name", None)
            payload["uid"] = e["uid"]
        action = ("manual" if _nothing_to_restore(e) else
                  "script" if e.get("kind") == "script" else
                  "delete" if cmd.startswith("delete-") else "update")
        steps.append(PlanStep(id="undo-%s" % e.get("step"), kind=str(e.get("kind") or ""),
                              command=cmd, describe=str(e.get("describe") or "Undo %s" % e.get("step")),
                              payload=payload, display_payload=copy.deepcopy(payload), rollback=None,
                              manual_steps=list(e.get("manual_steps") or []), action=action,
                              exists=e.get("probe")))
    undo_of = {id(s): e for s, e in zip(steps, entries)}
    left: List[dict] = []       # entries that are still to undo after this run
    inst_def = point.get("install") or {}
    publish_step = PlanStep(id="publish", kind="publish", command="publish",
                            describe="Publish the session", payload={}, display_payload={},
                            rollback=None, manual_steps=[], action="publish")
    steps.append(publish_step)
    install_step = None
    package = point.get("package")
    gateway = point.get("gateway")
    if install and package and gateway:
        ipayload = {"policy-package": package, "targets": [gateway],
                    "access": bool(inst_def.get("access", False)),
                    "threat-prevention": bool(inst_def.get("threat_prevention", True))}
        install_step = PlanStep(id="install", kind="install", command="install-policy",
                                describe="Install the policy of %s on %s" % (package, gateway),
                                payload=ipayload, display_payload=copy.deepcopy(ipayload),
                                rollback=None, manual_steps=[], action="install")
        steps.append(install_step)

    result = ApplyResult(ok=False, plan_id=plan_id, rollback_id=rid, steps=steps, error=None,
                         published=False, installed=False, kind="rollback")
    log.info("plan", "rolling back %s" % rid, server=p_server, gateway=gateway,
             steps=[s.id for s in steps])
    if getattr(client, "read_only", False):
        err = PlanError("This session is read-only", code="plan.read_only",
                        fix=_read_only_fix(client), state="Nothing was changed.")
        _log_err(log, err)
        result.error = err
        result.message = err.state or ""
        return result

    changed: List[PlanStep] = []
    script_errors: List[PlanError] = []
    scripts_done: List[str] = []
    current: Optional[PlanStep] = None
    try:
        for step in steps:
            if step is publish_step:
                break
            current = step
            entry = undo_of[id(step)]
            if entry.get("unknown"):
                result.warnings.append(_not_restored(entry["unknown"], str(gateway)))
            if step.action == "manual":
                step.status, step.message = "manual", "You do this: the earlier value is not known"
                _emit(progress_cb, log, step.id, "manual", None, step.message)
                continue
            if step.action == "script":
                err2 = _apply_script(client, step, progress_cb, log)
                if err2 is None:
                    scripts_done.append(step.id)
                    if entry.get("step") == "moderation":
                        result.moderation_enabled = bool(re.search(
                            r"-v true\b", str(step.payload.get("script") or "")))
                        if not result.moderation_enabled:
                            _forget_moderation(state, log, point)
                else:
                    left.append(entry)
                    _manual_if_denied(step, err2, progress_cb, log)
                    script_errors.append(_script_error(None, step, err2, rid,  # type: ignore[arg-type]
                                                       installed=False, undoing=True))
                continue
            if _undo_one(client, step, progress_cb, log, result.warnings):
                left.append(entry)
            if step.status == "done":
                changed.append(step)
        current = publish_step
        if changed:
            _emit(progress_cb, log, publish_step.id, "running", 0, "Publishing")
            t0 = time.monotonic()
            client.publish(progress_cb=lambda pct, st, msg: _emit(progress_cb, log, "publish",
                                                                  "running", pct, msg or st))
            publish_step.ms = int((time.monotonic() - t0) * 1000)
            publish_step.status = "done"
            publish_step.message = "Published %d change%s" % (
                len(changed), "" if len(changed) == 1 else "s")
            result.published = True
        else:
            publish_step.status = "skipped"
            publish_step.message = "Nothing to publish"
        _emit(progress_cb, log, publish_step.id, publish_step.status, 100, publish_step.message)
        current = None
    except BaseException as exc:  # noqa: BLE001
        discarded = client.discard() is not False
        if not isinstance(exc, Exception):
            raise
        if not isinstance(exc, AiguardError):
            _log_err(log, exc)  # type and traceback
        err = exc if isinstance(exc, AiguardError) else AiguardError(
            "Unexpected error during rollback", code="aiguard.internal",
            why="%s: %s" % (type(exc).__name__, exc), fix=["Send the log file to the demo owner"])
        uncertain = current is publish_step and _outcome_unknown(exc)
        if uncertain:
            outcome = ("The rollback publish may or may not have completed (connection lost, "
                       "timeout or task polling error).")
        elif changed and not discarded:
            outcome = ("Nothing was published by the rollback; the demo objects are still in "
                       "place. " + _not_discarded(client, changed))
        else:
            outcome = "Nothing was changed by the rollback; the demo objects are still in place."
            if changed:
                err.fix = _after_discard_fix(err.fix, Step(
                    "run aiguard rollback %s again" % rid,
                    web='press "Roll back %s" on Approve and install again' % rid))
        if scripts_done:
            outcome += " The gateway script(s) %s already ran." % ", ".join(scripts_done)
        err.state = outcome + " Fix the problem, then run aiguard rollback %s again." % rid
        if current is not None:
            current.status = "failed"
            current.message = err.what
            _emit(progress_cb, log, current.id, "failed", None, err.what)
        _skip_rest(steps, progress_cb, log, "Not run: an earlier step failed")
        _log_err(log, err)
        result.error = err
        result.message = err.state
        return result

    left.reverse()      # back to the order in which they were applied
    _mark(state, log, rid, status="rollback-published" if result.published else status,
          rollback_published_at=_now() if result.published else None, objects=left)
    if install_step is not None:
        fake_plan = Plan(plan_id=plan_id, server=c_server or p_server, domain=point.get("domain"),
                         gateway=str(gateway), package=str(package), threat_layer=None, steps=[],
                         warnings=[], created_at="")
        err3, task3 = _apply_install(client, fake_plan, install_step, progress_cb, log)
        for w in (task3 or {}).get("warnings") or []:
            result.warnings.append("Install warning: %s" % w)
        if err3 is not None:
            status3, text3 = _install_outcome(
                client, str(gateway), install_step, err3, log,
                access_carries_https=str(point.get("template") or "") == "https-inspection")
            result.install_status = status3
            err3.state = ("The demo objects were removed%s. %s Run aiguard rollback %s again (it "
                          "skips what is gone), or install the policy in SmartConsole."
                          % (" and published" if result.published else "", text3, rid))
            err3.details["action"] = rollback_action(rid)
            _mark(state, log, rid, install_error=_short(err3.what, 200),
                  install_status=status3 or None)
            _skip_rest(steps, progress_cb, log, "Not run: install failed")
            _log_err(log, err3)
            result.error = err3
            result.message = err3.state
            return result
        result.installed = True
        result.install_status = {k: "installed" for k, on in (
            ("access", ipayload.get("access")),
            ("threat_prevention", ipayload.get("threat-prevention", True))) if on}
        _settle_installs(state, log, fake_plan, install_step)
    if script_errors:
        err4 = script_errors[0]
        err4.state = ("The demo objects were removed%s. Only this gateway setting is left; run the "
                      "commands under Fix, or run aiguard rollback %s again."
                      % (" and the policy installed" if result.installed else "", rid))
        _log_err(log, err4)
        result.error = err4
        result.message = err4.state
        _mark(state, log, rid, status="rollback-incomplete", script_error=_short(err4.what, 200))
        return result
    # Without an installation the gateway goes on enforcing the demo policy. Only a later run
    # of a point that was installed after its changes has nothing to install.
    install_pending = bool(package and gateway) and not result.installed and (
        bool(changed) or point.get("install_pending") is not False)
    result.complete = not left and not install_pending
    if install_pending:
        result.warnings.append("The policy was not installed, so %s may still enforce the demo "
                               "policy. Install the policy to finish the rollback." % gateway)
    _mark(state, log, rid, status="rolled-back" if result.complete else PARTIAL_STATUS,
          rolled_back_at=_now() if result.complete else None, install_pending=install_pending,
          rollback_installed=bool(result.installed))
    result.ok = True
    skipped = [s.id for s in steps if s.status == "skipped" and s.kind not in ("publish", "install")]
    result.message = "Rolled back %s: removed %d change%s%s%s%s." % (
        rid, len(changed), "" if len(changed) == 1 else "s",
        ", ran %d gateway script%s" % (len(scripts_done), "" if len(scripts_done) == 1 else "s")
        if scripts_done else "",
        ", installed the policy on %s" % gateway if result.installed else "",
        (" (skipped: %s)" % ", ".join(skipped)) if skipped else "")
    if not result.complete:
        result.message += " Not finished yet. Run aiguard rollback %s again%s." % (
            rid, " when %s is no longer in use" % ", ".join(
                str(e.get("name") or e.get("step")) for e in left) if left else "")
    log.info("plan", result.message, steps=["%s:%s" % (s.id, s.status) for s in steps])
    return result


def _undo_one(client: Any, step: PlanStep, cb: Optional[ProgressCb], log: Any,
              warnings: List[str]) -> bool:
    """Undo one object change. True when the object is still there because it is in use."""
    t0 = time.monotonic()
    step.status = "running"
    _emit(cb, log, step.id, "running", None, step.describe)
    cmd = str(step.command)
    if cmd.startswith("delete-") and "uid" not in step.payload and step.exists:
        # No uid recorded: delete by name only if the object is still ours.
        obj = _probe(client, step.exists)
        if obj is None:
            step.status, step.message = "skipped", "Already gone"
            _emit(cb, log, step.id, "skipped", None, step.message)
            return False
        if not _is_ours(obj):
            step.status = "skipped"
            step.message = "Kept: this object was not created by AI Guard Demo Kit"
            warnings.append("%s: %s" % (step.describe, step.message))
            _emit(cb, log, step.id, "skipped", None, step.message)
            return False
    try:
        _call_and_wait(client, cmd, step.payload, what=step.describe or cmd,
                       on_progress=lambda pct, st, msg: _emit(cb, log, step.id, "running", pct,
                                                              msg or st))
    except MgmtApiError as exc:
        if exc.api_code == _NOT_FOUND:
            step.status, step.message = "skipped", "Already gone"
            step.ms = int((time.monotonic() - t0) * 1000)
            log.info("plan", "%s: already gone" % step.id, command=cmd)
            _emit(cb, log, step.id, "skipped", None, step.message)
            return False
        said = " ".join(str(x or "") for x in (exc.server_said, exc.what))
        if cmd.startswith("delete-") and exc.api_code in _VALIDATION_CODES and _IN_USE_RE.search(said):
            step.status = "skipped"
            step.message = "Kept: still in use (%s)" % _short(exc.server_said or exc.what, 160)
            warnings.append("%s: %s" % (step.describe, step.message))
            _emit(cb, log, step.id, "skipped", None, step.message)
            return True
        raise
    step.ms = int((time.monotonic() - t0) * 1000)
    step.status = "done"
    step.message = "Deleted" if cmd.startswith("delete-") else "Done"
    log.info("plan", "undo %s done" % step.id, command=cmd, ms=step.ms)
    _emit(cb, log, step.id, "done", 100, step.message)
    return False
