"""Apply an approved plan: changes, rollback point, publish, install, scripts."""

from __future__ import annotations

import copy
import time
from typing import Any, Callable, Dict, List, Optional

from .. import redact as _redact
from ..errors import AiguardError, ApprovalError, PlanError
from ..steps import Step, rollback_action, with_fixes
from .common import _emit, _log_err, _log_of, _now, _outcome_unknown, _short, _state_or_default
from .execute import (_apply_change, _apply_install, _apply_script, _manual_if_denied, _mark,
                      _settle_installs, _skip_rest)
from .failures import (_after_discard_fix, _install_outcome, _is_permission_error, _not_ours_fix,
                       _read_only_fix, _same_ip_warning, _script_error)
from .model import ApplyResult, Plan, PlanStep, ProgressCb, compute_plan_id
from .scripts import _CONFP_SET_RE, _read_settings, _set_script_undo, _switches_text


def _undo_entry(plan: Plan, step: PlanStep) -> Optional[dict]:
    if not step.rollback:
        return None
    payload = step.payload if step.payload else step.display_payload
    entry = {
        "step": step.id, "kind": step.kind, "action": step.action, "command": step.command,
        "name": payload.get("name") if isinstance(payload, dict) else None,
        "uid": step.result_uid or step.existing_uid,
        "describe": step.rollback.get("describe") or ("Undo " + step.id),
        "rollback": {"command": step.rollback["command"],
                     "payload": copy.deepcopy(step.rollback.get("payload") or {})},
        "probe": copy.deepcopy(step.exists) if step.exists else None,
        "manual_steps": list(step.rollback.get("manual_steps") or []),
    }
    if step.kind == "set":
        entry["before"] = {c["setting"]: c["before"] for c in step.changes}
        entry["unknown"] = list(step.rollback.get("unknown") or [])
    if step.taken_over:
        entry["taken_over"] = True
    return entry


def _wants_undo(step: PlanStep) -> bool:
    if step.status == "done" and step.action in ("add", "update", "script"):
        return True
    # An object of ours that existed and was kept as it is: rollback still removes it.
    return step.kind == "add" and step.action == "none"


def _point(plan: Plan, objects: List[dict]) -> dict:
    return {
        "kind": "plan", "template": plan.template, "plan_id": plan.plan_id,
        "summary": "%s on %s" % (plan.title or plan.template, plan.gateway),
        "server": plan.server, "domain": plan.domain, "gateway": plan.gateway,
        "package": plan.package, "threat_layer": plan.threat_layer, "https_layer": plan.https_layer,
        "install": {"access": bool(plan.install_access),
                    "threat_prevention": bool(plan.install_threat_prevention)},
        "objects": objects,
    }


def _notify_point(cb: Optional[Callable[[str], None]], rid: Optional[str], log: Any) -> None:
    if cb is None or not rid:
        return
    try:
        cb(rid)
    except Exception as exc:  # noqa: BLE001 - a caller's hook must not break the apply
        try:
            log.debug("plan", "rollback point callback failed", error=repr(exc))
        except Exception:  # noqa: BLE001
            pass


def apply_plan(client: Any, plan: Plan, *, approved_plan_id: str,
               secrets: Optional[Dict[str, str]] = None, progress_cb: Optional[ProgressCb] = None,
               log: Any = None, state: Any = None,
               on_rollback_point: Optional[Callable[[str], None]] = None,
               should_stop: Optional[Callable[[], bool]] = None) -> ApplyResult:
    """Apply an approved plan. ``approved_plan_id`` must equal ``plan.plan_id`` (and the
    plan must not have changed since its id was computed), else :class:`ApprovalError`.

    Order: object changes -> rollback point saved -> publish -> install -> scripts.
    ``progress_cb(step_id, status, pct, message)``; status is ``running`` / ``done`` /
    ``failed`` / ``skipped`` / ``manual``. Failures are returned in ``ApplyResult.error``
    (never raised), except approval problems. A gateway script that did not run (no
    permission, failed, result unknown) after a successful install leaves ``ok`` True and
    is reported in ``ApplyResult.notices`` (five-field dicts) and ``warnings``.

    ``on_rollback_point(rid)`` is called as soon as the rollback point is saved (before
    publish), so a caller can mark it when the run is cut short. ``should_stop()`` is
    asked before every change and before publish: True stops the run there (the session
    is discarded, nothing is published; ``plan.stopped``), e.g. because the session was
    discarded from another thread at shutdown.
    """
    log = _log_of(client, log)
    state = _state_or_default(state)
    approved = str(approved_plan_id or "").strip().lower()
    if approved != plan.plan_id:
        err = ApprovalError(
            "The approved plan id does not match this plan",
            why="Plan %s is ready, but approval was given for %s." % (plan.plan_id, approved or "(none)"),
            fix=["Review the plan again and approve plan %s" % plan.plan_id],
            state="Nothing was changed.",
            details={"plan_id": plan.plan_id, "approved": approved})
        _log_err(log, err)
        raise err
    actual = compute_plan_id(plan)
    if actual != plan.plan_id:
        err = ApprovalError(
            "The plan changed after it was approved",
            why="Its content no longer matches plan %s." % plan.plan_id,
            fix=["Build the plan again, review it and approve the new plan id"],
            state="Nothing was changed.", details={"plan_id": plan.plan_id, "now": actual})
        _log_err(log, err)
        raise err
    if getattr(plan, "_published", False):
        err = PlanError("Plan %s was already applied" % plan.plan_id, code="plan.already_applied",
                        fix=["Build a new plan (it will update the existing objects) and approve it"],
                        state="Nothing was changed by this attempt.")
        _log_err(log, err)
        raise err

    for value in list((getattr(plan, "_secrets", None) or {}).values()) + \
            [v for v in (secrets or {}).values() if v]:
        _redact.register_secret(value)
    for s in plan.steps:
        s.status, s.message, s.ms, s.result_uid = "pending", (s.message if s.action == "none" else ""), 0, None

    result = ApplyResult(ok=False, plan_id=plan.plan_id, rollback_id=None, steps=plan.steps,
                         error=None, published=False, installed=False)
    log.info("plan", "applying plan %s" % plan.plan_id, gateway=plan.gateway, package=plan.package,
             steps=["%s:%s" % (s.id, s.action) for s in plan.steps])

    if getattr(client, "read_only", False):
        err = PlanError("This session is read-only", code="plan.read_only",
                        why="The plan can be reviewed in a read-only session, but not applied.",
                        fix=_read_only_fix(client), state="Nothing was changed.")
        _log_err(log, err)
        result.error = err
        result.message = err.state or ""
        return result

    pre = [s for s in plan.steps if s.kind in ("add", "set", "manual")]
    publish_step = plan.step("publish") or next((s for s in plan.steps if s.kind == "publish"), None)
    install_step = next((s for s in plan.steps if s.kind == "install"), None)
    scripts = [s for s in plan.steps if s.kind == "script"]

    rid: Optional[str] = None
    objects: List[dict] = []
    changed: List[PlanStep] = []
    current: Optional[PlanStep] = None

    def stop_here(before: str) -> None:
        try:
            stop = bool(should_stop()) if should_stop is not None else False
        except Exception:  # noqa: BLE001 - a broken probe does not stop an approved run
            stop = False
        if stop:
            raise PlanError(
                "The apply was stopped before %s" % before, code="plan.stopped",
                why="The demo session was discarded or closed while the plan was being "
                    "applied (for example, the web console was shutting down).",
                fix=["Build the plan again, review it and approve it"])

    try:
        for step in pre:
            current = None
            stop_here(step.command or step.id)
            current = step
            _apply_change(client, step, progress_cb, log)
            if step.status == "done":
                changed.append(step)
        current = None
        for step in pre:
            if _wants_undo(step):
                entry = _undo_entry(plan, step)
                if entry:
                    objects.append(entry)
        if objects:
            try:
                rid = state.add_rollback(_point(plan, objects))
            except (ValueError, TypeError, OSError) as exc:
                raise PlanError("Could not save the rollback point", code="plan.state",
                                why="aiguard saves how to undo the change before publishing it, "
                                    "and saving failed: %s" % exc,
                                fix=[Step("Check that the aiguard home folder is writable (%s)"
                                          % getattr(state, "path", "state.json"),
                                          web="Check that the AI Guard home folder is writable "
                                              "(%s)" % getattr(state, "path", "state.json")),
                                     "Then apply the plan again"]) from None
            result.rollback_id = rid
            log.info("plan", "rollback point %s saved" % rid, objects=len(objects))
            _notify_point(on_rollback_point, rid, log)
        if publish_step is not None:
            if changed:
                stop_here("publish")
            current = publish_step
            if changed:
                _emit(progress_cb, log, publish_step.id, "running", 0, "Publishing")
                t0 = time.monotonic()
                publish_step.status = "running"
                pub = client.publish(progress_cb=lambda pct, st, msg: _emit(
                    progress_cb, log, publish_step.id, "running", pct, msg or st))
                publish_step.ms = int((time.monotonic() - t0) * 1000)
                publish_step.status = "done"
                publish_step.message = "Published %d change%s" % (len(changed), "" if len(changed) == 1 else "s")
                pub_warnings = pub.get("warnings") if isinstance(pub, dict) else None
                for w in pub_warnings or []:
                    result.warnings.append("Publish warning: %s" % w)
                plan._published = True  # type: ignore[attr-defined]
                result.published = True
            else:
                publish_step.status = "skipped"
                publish_step.message = "Nothing to publish"
            _emit(progress_cb, log, publish_step.id, publish_step.status, 100, publish_step.message)
            current = None
    except BaseException as exc:  # noqa: BLE001 - discard on any failure before publish
        # A publish the server accepted but whose task did not end as failed (lost connection,
        # timeout, an error while polling) may still complete on the server: keep the rollback
        # point usable instead of calling it discarded.
        uncertain = current is publish_step and publish_step is not None and _outcome_unknown(exc)
        discarded = client.discard() is not False
        if rid and not uncertain:
            _mark(state, log, rid, status="discarded", note="Publish did not complete; the "
                  "session was discarded")
            result.rollback_id = None
        elif rid:
            _mark(state, log, rid, status="publish-unknown",
                  note="Publish result unknown (connection, timeout or task polling error)")
        if not isinstance(exc, Exception):
            raise
        if not isinstance(exc, AiguardError):
            _log_err(log, exc)  # type and traceback
        err = exc if isinstance(exc, AiguardError) else AiguardError(
            "Unexpected error while applying the plan", code="aiguard.internal",
            why="%s: %s" % (type(exc).__name__, exc),
            fix=["Send the log file to the demo owner"])
        if uncertain and rid:
            err.state = ("The publish may or may not have completed. aiguard discarded what was "
                         "still unpublished. Check SmartConsole (Manage & Settings > Sessions); "
                         "if the changes were published, undo them with: aiguard rollback %s" % rid)
            err.details["action"] = rollback_action(rid)
        elif changed and not discarded:
            # The session is gone (expired, logged out): its changes could not be discarded
            # and stay in it, locked, until someone discards that session.
            err.state = ("Nothing was published. aiguard could not discard this session's "
                         "unpublished changes (%s) because the management session ended: "
                         "SmartConsole > Manage & Settings > Sessions > View Sessions: discard "
                         "the session %s." % (", ".join(s.id for s in changed),
                                              getattr(client, "_session_opts", {}).get(
                                                  "session_name") or "aiguard-demo"))
        else:
            err.state = ("Nothing was changed. aiguard discarded this session's unpublished "
                         "changes (%s)." % ", ".join(s.id for s in changed) if changed else
                         "Nothing was changed.")
            if changed:
                err.fix = _after_discard_fix(err.fix, "apply the plan again")
        if (current is not None and current.command == "add-host"
                and getattr(err, "code", None) == "mgmt.validation" and _same_ip_warning(err)):
            text = ("Another host object already has this IP address: use it as the rule's "
                    "protected scope (%s), then build the plan again")
            err.fix = [Step(text % "CLI: --scope <its name>; web console: Configure > Protected "
                                   "scope",
                            web=text % "Configure > Protected scope")] + list(err.fix)
        if current is not None:
            current.status = "failed"
            current.message = err.what
            _emit(progress_cb, log, current.id, "failed", None, err.what)
        _skip_rest(plan.steps, progress_cb, log, "Not run: an earlier step failed")
        _log_err(log, err)
        result.error = err
        result.message = err.state
        return result

    if rid:
        _mark(state, log, rid, status="published" if result.published else "recorded",
              published_at=_now() if result.published else None)
    n = len(changed)
    undo = (" Undo: aiguard rollback %s" % rid) if rid else ""

    if install_step is not None:
        ok, task = _apply_install(client, plan, install_step, progress_cb, log)
        for w in (task or {}).get("warnings") or []:
            result.warnings.append("Install warning: %s" % w)
        if isinstance(ok, AiguardError):
            err = ok
            status, text = _install_outcome(client, plan.gateway, install_step, err, log,
                                            access_carries_https=plan.template == "https-inspection")
            result.install_status = status
            if result.published:
                err.state = "Published %d object%s. %s%s" % (n, "" if n == 1 else "s", text, undo)
            else:
                err.state = "Nothing was published by this run. %s" % text
            _not_ours_fix(err, plan, rid)
            if rid:
                if not any("aiguard rollback %s" % rid in f for f in err.fix):
                    err.fix = list(err.fix) + [Step(
                        "To undo the published changes: aiguard rollback %s" % rid,
                        web='To undo the published changes: press "Roll back %s" on Approve and '
                            'install' % rid, action=rollback_action(rid))]
                err.details["action"] = rollback_action(rid)
                _mark(state, log, rid, install_error=_short(err.what, 200),
                      install_status=status or None)
            _skip_rest(plan.steps, progress_cb, log, "Not run: install failed")
            _log_err(log, err)
            result.error = err
            result.message = err.state
            return result
        result.installed = True
        result.install_status = {k: "installed" for k, on in (
            ("access", install_step.payload.get("access")),
            ("threat_prevention", install_step.payload.get("threat-prevention", True))) if on}
        _settle_installs(state, log, plan, install_step)
        if rid:
            _mark(state, log, rid, status="installed", installed_at=_now())

    for step in scripts:
        if step.action == "manual":
            step.status = "manual"
            step.message = "You do this (see the steps)"
            _emit(progress_cb, log, step.id, "manual", None, step.message)
            if step.id == "moderation":
                result.moderation_enabled = False
            continue
        # Record how to undo the script before it runs (the gateway changes at once and
        # cannot be discarded): an interrupted or uncertain run can still be rolled back.
        before = _read_settings(client, step, log)
        if before and before == dict(_CONFP_SET_RE.findall(str(step.payload.get("script") or ""))):
            # Nothing to change, so nothing for the rollback to undo either.
            step.status = "skipped"
            step.message = "Already %s; left as it is" % _switches_text(before)
            _emit(progress_cb, log, step.id, "skipped", None, step.message)
            if step.id == "moderation":
                result.moderation_enabled = True
                if rid:
                    _mark(state, log, rid, moderation_on=True)
            continue
        entry = _undo_entry(plan, step)
        if entry and step.read_first:
            _set_script_undo(entry, before, str(step.rollback.get("setting") or ""))
        if entry:
            entry["pending"] = True
            objects.append(entry)
            try:
                if rid:
                    state.mark_rollback(rid, objects=objects)   # not _mark: it hides a failure
                else:
                    rid = state.add_rollback(_point(plan, objects))
                    result.rollback_id = rid
                    undo = " Undo: aiguard rollback %s" % rid
                    _notify_point(on_rollback_point, rid, log)
            except (ValueError, TypeError, OSError) as exc:
                result.warnings.append("Could not record how to undo step %s: %s" % (step.id, exc))
        err2 = _apply_script(client, step, progress_cb, log)
        unknown = err2 is not None and _outcome_unknown(err2) and not _is_permission_error(err2)
        if entry:
            if err2 is None or unknown:
                entry.pop("pending", None)
                if unknown:
                    entry["uncertain"] = True
            else:
                objects.remove(entry)   # the script definitely did not run
            if rid and not objects:
                # The point held only this script: nothing is left to undo.
                _mark(state, log, rid, objects=objects, status="discarded",
                      note="The gateway script did not run; nothing to undo")
                rid = None
                result.rollback_id = None
                undo = ""
            elif rid:
                _mark(state, log, rid, objects=objects, scripts_applied=True if err2 is None else None)
        if entry and step.read_first and not before and (err2 is None or unknown):
            result.warnings.append("The setting from before this plan could not be read. "
                                   "Rollback will do this: %s" % entry["describe"])
        if err2 is None:
            if step.id == "moderation":
                result.moderation_enabled = True
            continue
        if step.id == "moderation":
            result.moderation_enabled = None if unknown else False
        _manual_if_denied(step, err2, progress_cb, log)
        err = _script_error(plan, step, err2, rid, installed=result.installed, unknown=unknown)
        _log_err(log, err)
        # A gateway setting the user finishes by hand (or that may already be on) does not
        # undo the published and installed policy: report it as a warning with its fix.
        result.notices.append(err.to_dict())
        result.warnings.append(with_fixes(
            "%s. %s" % (err.what.rstrip("."), (err.why or "").strip()), err.fix))

    for s in plan.steps:
        if s.action == "manual" and s.status == "pending":
            s.status = "manual"
    manual = [s.id for s in plan.steps if s.status == "manual"]
    if manual:
        result.warnings.append("Do these steps by hand: %s" % ", ".join(manual))
    result.warnings.extend(plan.warnings)
    if result.error is None:
        result.ok = True
        bits = []
        if result.published:
            bits.append("Published %d change%s" % (n, "" if n == 1 else "s"))
        else:
            bits.append("Nothing needed publishing")
        if result.installed:
            bits.append("installed the policy on %s" % plan.gateway)
        elif install_step is None and result.published:
            bits.append("did not install the policy (install was turned off; install it in "
                        "SmartConsole when ready)")
        result.message = " and ".join(bits) + "." + undo
        if result.notices:
            result.message += " Still to do: %s." % "; ".join(
                str(nt.get("what") or "") for nt in result.notices)
    else:
        result.message = result.error.state or ""
    log.info("plan", "plan %s %s" % (plan.plan_id, "applied" if result.ok else "applied with errors"),
             rollback_id=rid, published=result.published, installed=result.installed,
             steps=["%s:%s" % (s.id, s.status) for s in plan.steps])
    return result
