"""Apply an approved plan: changes, rollback point, publish, install, scripts."""

from __future__ import annotations

import copy
import time
from typing import Any, Callable, Dict, List, Optional

from .. import redact as _redact
from ..errors import AiguardError, ApprovalError, PlanError
from ..steps import Step, rollback_action, with_fixes
from .common import (_count, _emit, _log_err, _log_of, _may_have_changed, _now, _outcome_unknown,
                     _short, _state_or_default, _titles)
from .execute import (_apply_change, _apply_install, _apply_script, _manual_if_denied, _mark,
                      _settle_installs, _skip_rest)
from .failures import (_after_discard_fix, _install_outcome, _never_ran, _not_discarded,
                       _not_ours_fix, _read_only_fix, _same_ip_warning, _script_error)
from .model import ApplyResult, Plan, PlanStep, ProgressCb, compute_plan_id
from .scripts import _read_settings, _script_values, _set_script_undo, _switches_text


def _undo_entry(step: PlanStep) -> Optional[dict]:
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
        "gateway_uid": plan.gateway_uid,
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
               should_stop: Optional[Callable[[], bool]] = None, used_by: str = "") -> ApplyResult:
    """Apply an approved plan. ``approved_plan_id`` must equal ``plan.plan_id`` (and the
    plan must not have changed since its id was computed), else :class:`ApprovalError`.

    Order: object changes -> rollback point saved -> publish -> install -> scripts.
    ``progress_cb(step_id, status, pct, message)``; status is ``running`` / ``done`` /
    ``failed`` / ``skipped`` / ``manual``. Failures are returned in ``ApplyResult.error``
    (never raised), except approval problems. A gateway script that did not end well (no
    permission, failed, result unknown) after a successful install leaves ``ok`` True and
    is reported in ``ApplyResult.notices`` (five-field dicts) and ``warnings``.

    ``on_rollback_point(rid)`` is called as soon as the rollback point is saved (before
    publish), so a caller can mark it when the run is cut short. ``should_stop()`` is
    asked before every change and before publish: True stops the run there (the session
    is discarded, nothing is published; ``plan.stopped``), e.g. because the session was
    discarded from another thread at shutdown. ``used_by`` says in words who runs this; a
    rollback of the same point is refused with it until this run has ended.
    """
    log = _log_of(client, log)
    _check_approval(plan, approved_plan_id, log)
    for value in list((getattr(plan, "_secrets", None) or {}).values()) + list((secrets or {}).values()):
        if value:
            _redact.register_secret(value)
    for s in plan.steps:
        s.status, s.ms, s.result_uid = "pending", 0, None
        s.message = s.message if s.action == "none" else ""
    log.info("plan", "applying plan %s" % plan.plan_id, gateway=plan.gateway, package=plan.package,
             steps=["%s:%s" % (s.id, s.action) for s in plan.steps])
    run = _ApplyRun(client, plan, progress_cb, log, _state_or_default(state), on_rollback_point,
                    should_stop, used_by)
    return run.run()


def _check_approval(plan: Plan, approved_plan_id: str, log: Any) -> None:
    """Raise when the approval is not for exactly this plan, or the plan already ran."""
    approved = str(approved_plan_id or "").strip().lower()
    actual = compute_plan_id(plan)
    err: Optional[AiguardError] = None
    if approved != plan.plan_id:
        err = ApprovalError(
            "The approved plan id does not match this plan",
            why="Plan %s is ready, but approval was given for %s." % (plan.plan_id, approved or "(none)"),
            fix=["Review the plan again and approve plan %s" % plan.plan_id],
            state="Nothing was changed.",
            details={"plan_id": plan.plan_id, "approved": approved})
    elif actual != plan.plan_id:
        err = ApprovalError(
            "The plan changed after it was approved",
            why="Its content no longer matches plan %s." % plan.plan_id,
            fix=["Build the plan again, review it and approve the new plan id"],
            state="Nothing was changed.", details={"plan_id": plan.plan_id, "now": actual})
    elif plan.published:
        err = PlanError("Plan %s was already applied" % plan.plan_id, code="plan.already_applied",
                        fix=["Build a new plan (it will update the existing objects) and approve it"],
                        state="Nothing was changed by this attempt.")
    if err is not None:
        _log_err(log, err)
        raise err


class _ApplyRun(object):
    """One run of an approved plan. Each phase is a method, in the order of :meth:`run`."""

    def __init__(self, client: Any, plan: Plan, cb: Optional[ProgressCb], log: Any, state: Any,
                 on_rollback_point: Optional[Callable[[str], None]],
                 should_stop: Optional[Callable[[], bool]], used_by: str) -> None:
        self.client, self.plan, self.cb, self.log, self.state = client, plan, cb, log, state
        self.on_rollback_point, self.should_stop = on_rollback_point, should_stop
        self.used_by = {"doing": "apply", "by": used_by}
        self.result = ApplyResult(ok=False, plan_id=plan.plan_id, rollback_id=None, steps=plan.steps,
                                  error=None, published=False, installed=False)
        self.publish_step = next((s for s in plan.steps if s.kind == "publish"), None)
        self.install_step = next((s for s in plan.steps if s.kind == "install"), None)
        self.rid: Optional[str] = None          # the rollback point
        self.held: Optional[str] = None         # the same, also after it was given up
        self.objects: List[dict] = []           # how to undo what was done so far
        self.changed: List[PlanStep] = []
        self.current: Optional[PlanStep] = None

    def run(self) -> ApplyResult:
        if getattr(self.client, "read_only", False):
            return self._fail(PlanError(
                "This session is read-only", code="plan.read_only",
                why="The plan can be reviewed in a read-only session, but not applied.",
                fix=_read_only_fix(self.client), state="Nothing was changed."))
        try:
            try:
                self._make_changes()
                self._save_point()
                self._publish()
            except BaseException as exc:  # noqa: BLE001 - discard on any failure before publish
                return self._not_published(exc)
            self._mark_published()
            if self.install_step is not None:
                err = self._install(self.install_step)
                if err is not None:
                    return self._fail(err, "Not run: install failed")
            for step in self.plan.steps:
                if step.kind == "script":
                    self._run_script(step)
            return self._finish()
        finally:
            if self.held:
                self.state.release(self.held)

    # ------------------------------------------------------------------ helpers

    def _emit(self, step: PlanStep, status: str, pct: Optional[int], message: str) -> None:
        _emit(self.cb, self.log, step.id, status, pct, message)

    def _mark(self, **fields: Any) -> None:
        if self.rid:
            _mark(self.state, self.log, self.rid, **fields)

    def _undo_hint(self) -> str:
        return " Undo: aiguard rollback %s" % self.rid if self.rid else ""

    def _fail(self, err: AiguardError, skipped: str = "") -> ApplyResult:
        if skipped:
            _skip_rest(self.plan.steps, self.cb, self.log, skipped)
        _log_err(self.log, err)
        self.result.error = err
        self.result.message = err.state or ""
        return self.result

    def _stop_here(self, before: str) -> None:
        try:
            stop = bool(self.should_stop()) if self.should_stop is not None else False
        except Exception:  # noqa: BLE001 - a broken probe does not stop an approved run
            stop = False
        if stop:
            raise PlanError(
                "The apply was stopped before %s" % before, code="plan.stopped",
                why="The demo session was discarded or closed while the plan was being "
                    "applied (for example, the web console was shutting down).",
                fix=["Build the plan again, review it and approve it"])

    # ------------------------------------------------------------------ until the publish

    def _make_changes(self) -> None:
        for step in self.plan.steps:
            if step.kind not in ("add", "set", "manual"):
                continue
            self._stop_here(step.command or step.id)
            self.current = step
            _apply_change(self.client, step, self.cb, self.log)
            self.current = None
            if step.status == "done":
                self.changed.append(step)

    def _save_point(self) -> None:
        for step in self.plan.steps:
            entry = _undo_entry(step) if step.kind != "script" and _wants_undo(step) else None
            if entry:
                self.objects.append(entry)
        if not self.objects:
            return
        try:
            self._add_point()
        except (ValueError, TypeError, OSError) as exc:
            path = getattr(self.state, "path", "state.json")
            raise PlanError("Could not save the rollback point", code="plan.state",
                            why="aiguard saves how to undo the change before publishing it, "
                                "and saving failed: %s" % exc,
                            fix=[Step("Check that the aiguard home folder is writable (%s)" % path,
                                      web="Check that the AI Guard home folder is writable (%s)"
                                          % path),
                                 "Then apply the plan again"]) from None
        self.log.info("plan", "rollback point %s saved" % self.rid, objects=len(self.objects))

    def _add_point(self) -> None:
        self.rid = self.held = self.state.add_rollback(_point(self.plan, self.objects),
                                                       used_by=self.used_by)
        self.result.rollback_id = self.rid
        _notify_point(self.on_rollback_point, self.rid, self.log)

    def _publish(self) -> None:
        step = self.publish_step
        if step is None:
            return
        if self.changed:
            self._stop_here("publish")
            self.current = step
            self._emit(step, "running", 0, "Publishing")
            # From here on nobody can say that nothing was published, whatever ends this run.
            self._mark(status="publishing")
            t0 = time.monotonic()
            step.status = "running"
            pub = self.client.publish(
                progress_cb=lambda pct, st, msg: self._emit(step, "running", pct, msg or st),
                on_submit=lambda task_id: self._mark(publish_task=task_id))
            step.ms = int((time.monotonic() - t0) * 1000)
            step.status = "done"
            step.message = "Published %s" % _count(len(self.changed), "change")
            for w in (pub.get("warnings") if isinstance(pub, dict) else None) or []:
                self.result.warnings.append("Publish warning: %s" % w)
            self.plan._published = True  # type: ignore[attr-defined]
            self.result.published = True
        else:
            step.status = "skipped"
            step.message = "Nothing to publish"
        self._emit(step, step.status, 100, step.message)
        self.current = None

    def _not_published(self, exc: BaseException) -> ApplyResult:
        """Something failed before the publish had ended: discard, and say what is left."""
        # A publish the server accepted but whose task did not end as failed (lost connection,
        # timeout, an error while polling) may still complete on the server: keep the rollback
        # point usable instead of calling it discarded.
        publishing = self.current is not None and self.current is self.publish_step
        uncertain = publishing and _outcome_unknown(exc)
        maybe = list(self.changed)
        if not publishing and _may_have_changed(self.current, exc):
            maybe.append(self.current)      # type: ignore[arg-type]
        discarded = self.client.discard() is not False
        rid = self.rid
        if uncertain:
            self._mark(status="publish-unknown",
                       note="Publish result unknown (connection, timeout or task polling error)")
        else:
            self._mark(status="discarded", note="Publish did not complete; %s" % (
                "the session was discarded" if discarded else "the session could not be discarded"))
            self.result.rollback_id = None
        if not isinstance(exc, Exception):
            raise exc
        if not isinstance(exc, AiguardError):
            _log_err(self.log, exc)  # type and traceback
        err = exc if isinstance(exc, AiguardError) else AiguardError(
            "Unexpected error while applying the plan", code="aiguard.internal",
            why="%s: %s" % (type(exc).__name__, exc),
            fix=["Send the log file to the demo owner"])
        if uncertain and rid:
            err.state = ("The publish may or may not have completed. aiguard discarded what was "
                         "still unpublished. Check SmartConsole (Manage & Settings > Sessions); "
                         "if the changes were published, undo them with: aiguard rollback %s" % rid)
            err.details["action"] = rollback_action(rid)
        elif maybe and not discarded:
            # Its changes stay in the session, locked, until someone discards it.
            err.state = "Nothing was published. " + _not_discarded(self.client, maybe)
        elif maybe:
            err.state = ("Nothing was changed. aiguard discarded this session's unpublished "
                         "changes (%s)." % _titles(maybe))
            err.fix = _after_discard_fix(err.fix, "apply the plan again")
        else:
            err.state = "Nothing was changed."
        self._suggest_existing_host(err)
        if self.current is not None:
            self.current.status = "failed"
            self.current.message = err.what
            self._emit(self.current, "failed", None, err.what)
        return self._fail(err, "Not run: an earlier step failed")

    def _suggest_existing_host(self, err: AiguardError) -> None:
        if (self.current is None or self.current.command != "add-host"
                or getattr(err, "code", None) != "mgmt.validation" or not _same_ip_warning(err)):
            return
        text = ("Another host object already has this IP address: use it as the rule's "
                "protected scope (%s), then build the plan again")
        err.fix = [Step(text % "CLI: --scope <its name>; web console: Configure > Protected scope",
                        web=text % "Configure > Protected scope")] + list(err.fix)

    def _mark_published(self) -> None:
        # With the whole list again: this run alone knows what it did. Nothing had to be
        # published when every object was there already, so they are published, too.
        self._mark(status="published", objects=self.objects,
                   published_at=_now() if self.result.published else None)

    # ------------------------------------------------------------------ install

    def _install(self, step: PlanStep) -> Optional[AiguardError]:
        started = _now()
        err, task = _apply_install(self.client, self.plan, step, self.cb, self.log)
        for w in (task or {}).get("warnings") or []:
            self.result.warnings.append("Install warning: %s" % w)
        if err is not None:
            self._install_failed(step, err)
            return err
        self.result.installed = True
        self.result.install_status = {k: "installed" for k, on in (
            ("access", step.payload.get("access")),
            ("threat_prevention", step.payload.get("threat-prevention", True))) if on}
        _settle_installs(self.state, self.log, self.plan, step, started)
        self._mark(status="installed", installed_at=_now(), objects=self.objects)
        return None

    def _install_failed(self, step: PlanStep, err: AiguardError) -> None:
        status, text = _install_outcome(self.client, self.plan.gateway, step, err, self.log,
                                        access_carries_https=self.plan.template == "https-inspection")
        self.result.install_status = status
        if self.result.published:
            err.state = "Published %s. %s%s" % (_count(len(self.changed), "object"), text,
                                                self._undo_hint())
        else:
            err.state = "Nothing was published by this run. %s" % text
        rid = self.rid
        _not_ours_fix(err, self.plan, rid)
        if rid is None:
            return
        if not any("aiguard rollback %s" % rid in f for f in err.fix):
            err.fix = list(err.fix) + [Step(
                "To undo the published changes: aiguard rollback %s" % rid,
                web='To undo the published changes: press "Roll back %s" on Approve and '
                    'install' % rid, action=rollback_action(rid))]
        err.details["action"] = rollback_action(rid)
        self._mark(install_error=_short(err.what, 200), install_status=status or None)

    # ------------------------------------------------------------------ gateway scripts

    def _run_script(self, step: PlanStep) -> None:
        if step.action == "manual":
            step.status = "manual"
            step.message = "You do this (see the steps)"
            self._emit(step, "manual", None, step.message)
            self._moderation(step, False)
            return
        # Record how to undo the script before it runs (the gateway changes at once and
        # cannot be discarded): an interrupted or uncertain run can still be rolled back.
        before = _read_settings(self.client, step, self.log)
        if before and before == _script_values(step):
            # Nothing to change, so nothing for the rollback to undo either.
            step.status = "skipped"
            step.message = "Already %s; left as it is" % _switches_text(before)
            self._emit(step, "skipped", None, step.message)
            self._moderation(step, True)
            if step.id == "moderation":
                self._mark(moderation_on=True)
            return
        entry = self._record_script(step, before)
        err = _apply_script(self.client, step, self.cb, self.log)
        never_ran = err is not None and _never_ran(err)
        now: Dict[str, str] = {}
        if err is not None and not never_ran and err.code == "mgmt.task_failed":
            now = _read_settings(self.client, step, self.log)
        if never_ran or (now and now == before):
            self._forget_script(entry)
            never_ran = True
        elif entry:
            entry.pop("pending", None)
            if err is not None:
                entry["uncertain"] = True
            self._mark(objects=self.objects, scripts_applied=True if err is None else None,
                       status="installed" if self.result.installed else "published")
            if step.read_first and not before:
                self.result.warnings.append("The setting from before this plan could not be read. "
                                            "Rollback will do this: %s" % entry["describe"])
        on = err is None or bool(now) and now == _script_values(step)
        self._moderation(step, True if on else False if never_ran else None)
        if err is not None:
            self._script_failed(step, err, _switches_text(now) if now else "")

    def _moderation(self, step: PlanStep, on: Optional[bool]) -> None:
        if step.id == "moderation":
            self.result.moderation_enabled = on

    def _record_script(self, step: PlanStep, before: Dict[str, str]) -> Optional[dict]:
        entry = _undo_entry(step)
        if entry is None:
            return None
        if step.read_first:
            _set_script_undo(entry, before, str((step.rollback or {}).get("setting") or ""))
        entry["pending"] = True
        self.objects.append(entry)
        try:
            if self.rid:
                self.state.mark_rollback(self.rid, objects=self.objects)   # not _mark: it hides a failure
            else:
                self._add_point()
        except (ValueError, TypeError, OSError) as exc:
            self.result.warnings.append("Could not record how to undo this step: %s (%s)"
                                        % (step.describe or step.id, exc))
        return entry

    def _forget_script(self, entry: Optional[dict]) -> None:
        """The script changed nothing, so there is nothing to undo."""
        if entry is None:
            return
        self.objects.remove(entry)
        if self.objects:
            self._mark(objects=self.objects)
            return
        # The point held only this script.
        self._mark(objects=[], status="discarded",
                   note="The gateway script did not run; nothing to undo")
        self.rid = self.result.rollback_id = None

    def _script_failed(self, step: PlanStep, cause: AiguardError, found: str) -> None:
        _manual_if_denied(step, cause, self.cb, self.log)
        err = _script_error(self.plan, step, cause, self.rid, installed=self.result.installed,
                            found=found)
        _log_err(self.log, err)
        # A gateway setting the user finishes by hand (or that may already be on) does not
        # undo the published and installed policy: report it as a warning with its fix.
        self.result.notices.append(err.to_dict())
        self.result.warnings.append(with_fixes(
            "%s. %s" % (err.what.rstrip("."), (err.why or "").strip()), err.fix))

    # ------------------------------------------------------------------ the end

    def _finish(self) -> ApplyResult:
        result, plan = self.result, self.plan
        for s in plan.steps:
            if s.action == "manual" and s.status == "pending":
                s.status = "manual"
        manual = [s for s in plan.steps if s.status == "manual"]
        if manual:
            result.warnings.append("Do these steps by hand: %s" % _titles(manual))
        result.warnings.extend(plan.warnings)
        result.ok = True
        result.message = self._message() + self._undo_hint()
        if result.notices:
            result.message += " Still to do: %s." % "; ".join(
                str(notice.get("what") or "") for notice in result.notices)
        self.log.info("plan", "plan %s applied" % plan.plan_id, rollback_id=self.rid,
                      published=result.published, installed=result.installed,
                      steps=["%s:%s" % (s.id, s.status) for s in plan.steps])
        return result

    def _message(self) -> str:
        bits = ["Published %s" % _count(len(self.changed), "change") if self.result.published
                else "Nothing needed publishing"]
        if self.result.installed:
            bits.append("installed the policy on %s" % self.plan.gateway)
        elif self.install_step is None and self.result.published:
            bits.append("did not install the policy (install was turned off; install it in "
                        "SmartConsole when ready)")
        return " and ".join(bits) + "."
