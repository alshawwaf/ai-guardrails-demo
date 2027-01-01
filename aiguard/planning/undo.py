"""Roll back a rollback point, and say beforehand what that will do."""

from __future__ import annotations

import copy
import datetime as _dt
import re
import time
from typing import Any, List, Optional

from .. import gateways as _gateways
from .. import redact as _redact
from ..errors import AiguardError, MgmtApiError, PlanError
from ..state import (DONE_STATUSES, PARTIAL_STATUS, UNSETTLED_STATUSES, made_here, older_than,
                     same_domain, same_server)
from ..steps import Step, rollback_action
from .changes import _not_restored
from .common import (_NOT_FOUND, _call_and_wait, _emit, _is_ours, _count, _log_err, _log_of,
                     _may_have_changed, _now, _outcome_unknown, _probe, _short,
                     _state_or_default)
from .execute import (_apply_install, _apply_script, _forget_moderation, _manual_if_denied, _mark,
                      _settle_installs, _skip_rest)
from .failures import (_after_discard_fix, _install_outcome, _not_discarded, _read_only_fix,
                       _script_error)
from .model import ApplyResult, Plan, PlanStep, ProgressCb
from .scripts import _read_first_payload, _read_settings, _script_values, _switches_text

_VALIDATION_CODES = ("err_validation_failed", "generic_err_validation_failed", "generic_error")
_GONE = "Already gone"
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
             state: Any = None, used_by: str = "") -> ApplyResult:
    """Undo a rollback point: scripts (e.g. moderation off) and object changes in reverse
    order, publish, then install (Threat Prevention; plus Access Control when the plan
    installed it). Objects already gone are skipped with a note. When everything is undone
    the point is marked ``rolled-back``; running it again does nothing.

    When an object is still in use, or ``install`` is False (the gateway then goes on
    enforcing the demo policy), the point becomes ``rollback-partial``, keeps only what is
    left, and the same id can be rolled back again (``ApplyResult.complete`` is False).

    Raises :class:`PlanError` when the point cannot be rolled back from here or now: unknown,
    made on another server or in another domain, in use by another run, or its publish has not
    ended. ``used_by`` says in words who runs this (see :func:`~.apply.apply_plan`)."""
    log = _log_of(client, log)
    state = _state_or_default(state)
    held: Optional[str] = None
    try:
        point = _open_point(state, rollback_id)
        rid = str(point["id"])
        if point.get("status") in DONE_STATUSES:
            return _nothing_to_do(point, log)
        _check_place(client, point, log)
        if getattr(client, "read_only", False):
            return _read_only(client, point, log)
        _hold(state, point, used_by)
        held = rid
        # What the point says can have changed until this run held it.
        point = state.get_rollback(rid) or point
        if point.get("status") in DONE_STATUSES:
            return _nothing_to_do(point, log)
        published = _publish_ended(client, point, log)
        return _UndoRun(client, point, install, progress_cb, log, state, published).run()
    except PlanError as err:
        _log_err(log, err)
        raise
    finally:
        if held:
            state.release(held)


# ---------------------------------------------------------------------- may it run?


def _open_point(state: Any, rollback_id: Any) -> dict:
    point = state.get_rollback(rollback_id)
    if point is not None:
        return point
    known = [r.get("id") for r in state.list_rollbacks()]
    raise PlanError("No rollback point '%s'" % _short(str(rollback_id or ""), 20),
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


def _result(point: dict, **kw: Any) -> ApplyResult:
    return ApplyResult(**dict(dict(
        ok=False, plan_id=str(point.get("plan_id") or ""), rollback_id=str(point.get("id")), steps=[],
        error=None, published=False, installed=False, kind="rollback"), **kw))


def _nothing_to_do(point: dict, log: Any) -> ApplyResult:
    rid, at = point.get("id"), point.get("rolled_back_at")
    if point.get("status") == "rolled-back":
        msg = "Rollback point %s was already rolled back%s. Nothing to do." % (
            rid, " on %s" % at if at else "")
    else:
        msg = "Nothing to roll back: the changes of %s were discarded and never published." % rid
    log.info("plan", msg)
    return _result(point, ok=True, message=msg)


def _read_only(client: Any, point: dict, log: Any) -> ApplyResult:
    err = PlanError("This session is read-only", code="plan.read_only",
                    fix=_read_only_fix(client), state="Nothing was changed.")
    _log_err(log, err)
    return _result(point, error=err, message=err.state or "")


def _check_place(client: Any, point: dict, log: Any) -> None:
    """Raise unless the point was made on the server and in the domain of this session."""
    server = str(getattr(client, "server", "") or "")
    made_on, domain = str(point.get("server") or ""), point.get("domain")
    right_domain = same_domain(point, getattr(client, "domain", None))
    if made_on and server and right_domain and not made_here(point, client) and point.get("gateway_uid"):
        # Perhaps the same server under another address: then it has the point's gateway.
        try:
            _gateways.discover(client, log=log)
        except AiguardError as exc:
            log.info("plan", "could not look for the gateway of the rollback point", error=exc.what)
    right_server = not made_on or not server or same_server(
        point, server, getattr(client, "gateway_uids", ()))
    if right_server and right_domain:
        return
    rid, here = point.get("id"), getattr(client, "domain", None)
    there = "%s%s" % (made_on, " (domain %s)" % domain if domain else "")
    raise PlanError(
        "Rollback point %s belongs to another %s" % (rid, "domain" if right_server else
                                                     "management server"),
        code="plan.rollback_wrong_server",
        why="It was made through the address %s; this session is connected to %s%s." % (
            there, server, " (domain %s)" % here if here else ""),
        fix=["Connect to %s%s and run the rollback again" % (
            made_on, " domain %s" % domain if domain else "")],
        state="Nothing was changed.")


def _hold(state: Any, point: dict, used_by: str) -> None:
    """Keep other runs away from the point, or raise when one works on it."""
    rid = str(point["id"])
    if state.hold(rid, {"doing": "rollback", "by": used_by}):
        return
    raise PlanError(
        "Rollback point %s is in use" % rid, code="plan.rollback_in_use",
        why=in_use_text(state.user_of(state.get_rollback(rid) or point) or {}),
        fix=["Wait until it has ended, then run the rollback again"],
        state="Nothing was changed by this attempt.")


def in_use_text(user: dict) -> str:
    """Who works on a rollback point right now, as a sentence."""
    doing = ("The rollback of this point" if user.get("doing") == "rollback" else
             "The apply that made this point")
    return "%s has not ended yet%s%s." % (
        doing, ", started by %s" % user["by"] if user.get("by") else "",
        " at %s" % user["since"] if user.get("since") else "")


def _publish_ended(client: Any, point: dict, log: Any) -> Optional[bool]:
    """Were the changes of this point published? None: nobody knows. Raises while the server
    still works on the publish: a rollback now would find nothing to remove."""
    if point.get("status") not in UNSETTLED_STATUSES:
        return True
    task_id, status = point.get("publish_task"), ""
    if task_id:
        try:
            tasks = client.call("show-task", {"task-id": task_id}).get("tasks") or [{}]
            status = str(tasks[0].get("status") or "").lower()
        except AiguardError as exc:
            log.info("plan", "could not read the publish task", task_id=task_id, error=exc.what)
    if status in ("in progress", "pending"):
        raise PlanError(
            "The changes of rollback point %s are still being published" % point["id"],
            code="plan.publish_running",
            why="The management server has not finished the publish task yet.",
            fix=["Wait a minute, then run the rollback again"], state="Nothing was changed.")
    return {"succeeded": True, "succeeded with warnings": True, "failed": False}.get(status)


# ---------------------------------------------------------------------- the run


#: After this time a publish whose result nobody knows has ended.
_PUBLISH_ENDS_AFTER = _dt.timedelta(hours=1)


def _undo_step(entry: dict) -> PlanStep:
    """The step that undoes one entry of a rollback point."""
    undo = entry.get("rollback") or {}
    cmd = str(undo.get("command") or "")
    payload = copy.deepcopy(undo.get("payload") or {})
    if cmd.startswith("delete-") and entry.get("uid"):
        payload.pop("name", None)
        payload["uid"] = entry["uid"]
    action = ("manual" if _nothing_to_restore(entry) else
              "script" if entry.get("kind") == "script" else
              "delete" if cmd.startswith("delete-") else "update")
    return PlanStep(id="undo-%s" % entry.get("step"), kind=str(entry.get("kind") or ""),
                    command=cmd, describe=str(entry.get("describe") or "Undo %s" % entry.get("step")),
                    payload=payload, display_payload=copy.deepcopy(payload), rollback=None,
                    manual_steps=list(entry.get("manual_steps") or []), action=action,
                    exists=entry.get("probe"),
                    read_first=_read_first_payload(payload) if action == "script" else None)


def _install_step_of(point: dict) -> Optional[PlanStep]:
    package, gateway = point.get("package"), point.get("gateway")
    if not (package and gateway):
        return None
    wanted = point.get("install") or {}
    payload = {"policy-package": package, "targets": [gateway],
               "access": bool(wanted.get("access", False)),
               "threat-prevention": bool(wanted.get("threat_prevention", True))}
    return PlanStep(id="install", kind="install", command="install-policy",
                    describe="Install the policy of %s on %s" % (package, gateway),
                    payload=payload, display_payload=copy.deepcopy(payload),
                    rollback=None, manual_steps=[], action="install")


class _UndoRun(object):
    """One rollback of one point. Each phase is a method, in the order of :meth:`run`."""

    def __init__(self, client: Any, point: dict, install: bool, cb: Optional[ProgressCb],
                 log: Any, state: Any, was_published: Optional[bool]) -> None:
        self.client, self.point, self.cb, self.log, self.state = client, point, cb, log, state
        self.was_published = was_published
        self.rid = str(point["id"])
        self.gateway = str(point.get("gateway") or "")
        entries = [e for e in reversed(point.get("objects") or []) if isinstance(e, dict)]
        self.undo = [(_undo_step(e), e) for e in entries]
        self.publish_step = PlanStep(id="publish", kind="publish", command="publish",
                                     describe="Publish the session", payload={}, display_payload={},
                                     rollback=None, manual_steps=[], action="publish")
        self.install_step = _install_step_of(point) if install else None
        self.result = _result(point, steps=[s for s, _entry in self.undo] + [self.publish_step]
                              + ([self.install_step] if self.install_step else []))
        self.left: List[dict] = []              # entries that are still to undo after this run
        self.changed: List[PlanStep] = []
        self.scripts_done: List[dict] = []      # their entries
        self.script_errors: List[PlanError] = []
        self.current: Optional[PlanStep] = None

    def run(self) -> ApplyResult:
        self.log.info("plan", "rolling back %s" % self.rid, server=self.point.get("server"),
                      gateway=self.gateway, steps=[s.id for s in self.result.steps])
        try:
            for step, entry in self.undo:
                self.current = step
                self._undo_entry(step, entry)
            self._check_published()
            self._publish()
        except BaseException as exc:  # noqa: BLE001
            return self._not_published(exc)
        self.left.reverse()     # back to the order in which they were applied
        gone = self.result.published or not self.left
        self._mark(status="rollback-published" if gone else None, objects=self.left,
                   rollback_published_at=_now() if self.result.published else None)
        if self.install_step is not None:
            err = self._install(self.install_step)
            if err is not None:
                return self._fail(err, "Not run: install failed")
        return self._finish()

    # ------------------------------------------------------------------ helpers

    def _emit(self, step: PlanStep, status: str, pct: Optional[int], message: str) -> None:
        _emit(self.cb, self.log, step.id, status, pct, message)

    def _mark(self, **fields: Any) -> None:
        _mark(self.state, self.log, self.rid, **fields)

    def _fail(self, err: AiguardError, skipped: str = "") -> ApplyResult:
        if skipped:
            _skip_rest(self.result.steps, self.cb, self.log, skipped)
        _log_err(self.log, err)
        self.result.error = err
        self.result.message = err.state or ""
        return self.result

    def _kept(self) -> List[str]:
        """Names of the demo objects that are still there."""
        return [str(e.get("name") or e.get("step")) for e in self.left if e.get("kind") != "script"]

    def _removed_text(self) -> str:
        """What the rollback did with the demo objects, without a full stop."""
        kept = self._kept()
        done = " and the removal published" if self.result.published else ""
        if kept:
            return "These demo objects are still in place: %s. The others were removed%s" % (
                ", ".join(kept), done)
        return "The demo objects were removed%s" % (" and published" if done else "")

    # ------------------------------------------------------------------ until the publish

    def _undo_entry(self, step: PlanStep, entry: dict) -> None:
        if entry.get("unknown"):
            self.result.warnings.append(_not_restored(entry["unknown"], self.gateway))
        if step.action == "manual":
            step.status, step.message = "manual", "You do this: the earlier value is not known"
            self._emit(step, "manual", None, step.message)
        elif step.action == "script":
            self._undo_script(step, entry)
        else:
            if _undo_one(self.client, step, self.cb, self.log, self.result.warnings):
                self.left.append(entry)
            if step.status == "done":
                self.changed.append(step)

    def _undo_script(self, step: PlanStep, entry: dict) -> None:
        err = _apply_script(self.client, step, self.cb, self.log)
        found = ""
        if err is not None and getattr(err, "code", None) == "mgmt.task_failed":
            now = _read_settings(self.client, step, self.log)
            if now and now == _script_values(step):
                err = None      # it reported a failure, and did its work
                step.status, step.message = "done", "Done (the script reported an error)"
                self._emit(step, "done", 100, step.message)
            elif now:
                found = _switches_text(now)
        if err is not None:
            self.left.append(entry)
            _manual_if_denied(step, err, self.cb, self.log)
            self.script_errors.append(_script_error(None, step, err, self.rid, installed=False,
                                                    undoing=True, found=found))
            return
        self.scripts_done.append(entry)
        if entry.get("step") == "moderation":
            on = bool(re.search(r"-v true\b", str(step.payload.get("script") or "")))
            self.result.moderation_enabled = on
            if not on:
                _forget_moderation(self.state, self.log, self.point)

    def _check_published(self) -> None:
        """Objects that are not there can also be not there yet, while the publish that
        creates them has not ended."""
        gone = [s for s, _e in self.undo if s.status == "skipped" and s.message == _GONE]
        limit = _dt.datetime.now(_dt.timezone.utc) - _PUBLISH_ENDS_AFTER
        if self.was_published is not None or not gone or older_than(self.point, limit):
            return
        raise PlanError(
            "The changes of rollback point %s were not found yet" % self.rid,
            code="plan.publish_unknown",
            why="The connection ended while they were being published, and the management server "
                "does not say how the publish ended. It may still be running.",
            fix=["SmartConsole > Manage & Settings > Sessions > View Sessions: check if the "
                 "session aiguard-demo is still publishing, or still has unpublished changes",
                 "Wait a few minutes, then run the rollback again. One hour after the apply it "
                 "takes missing objects as never published"])

    def _publish(self) -> None:
        step = self.current = self.publish_step
        if self.changed:
            self._emit(step, "running", 0, "Publishing")
            t0 = time.monotonic()
            self.client.publish(
                progress_cb=lambda pct, st, msg: self._emit(step, "running", pct, msg or st))
            step.ms = int((time.monotonic() - t0) * 1000)
            step.status = "done"
            step.message = "Published %s" % _count(len(self.changed), "change")
            self.result.published = True
        else:
            step.status = "skipped"
            step.message = "Nothing to publish"
        self._emit(step, step.status, 100, step.message)
        self.current = None

    def _not_published(self, exc: BaseException) -> ApplyResult:
        """Something failed before the publish had ended: discard, and say what is left."""
        publishing = self.current is self.publish_step
        maybe = list(self.changed)
        if not publishing and _may_have_changed(self.current, exc):
            maybe.append(self.current)      # type: ignore[arg-type]
        discarded = self.client.discard() is not False
        if self.scripts_done:
            # The gateway has it back already, whatever happens to the objects.
            self._mark(objects=[e for e in self.point.get("objects") or []
                                if not any(e is d for d in self.scripts_done)])
        if not isinstance(exc, Exception):
            raise exc
        if not isinstance(exc, AiguardError):
            _log_err(self.log, exc)  # type and traceback
        err = exc if isinstance(exc, AiguardError) else AiguardError(
            "Unexpected error during rollback", code="aiguard.internal",
            why="%s: %s" % (type(exc).__name__, exc), fix=["Send the log file to the demo owner"])
        err.state = "%s Fix the problem, then run aiguard rollback %s again." % (
            self._outcome(err, maybe, discarded, publishing and _outcome_unknown(exc)), self.rid)
        if self.current is not None:
            self.current.status = "failed"
            self.current.message = err.what
            self._emit(self.current, "failed", None, err.what)
        return self._fail(err, "Not run: an earlier step failed")

    def _outcome(self, err: AiguardError, maybe: List[PlanStep], discarded: bool,
                 uncertain: bool) -> str:
        """What is left after a failure, in words."""
        scripts = ""
        if self.scripts_done:
            scripts = ("Content moderation was set back on the gateway. "
                       if all(e.get("step") == "moderation" for e in self.scripts_done) else
                       "These gateway settings were set back: %s. " % "; ".join(
                           str(e.get("describe") or e.get("step")) for e in self.scripts_done))
        if uncertain:
            return scripts + ("The rollback publish may or may not have completed (connection "
                              "lost, timeout or task polling error).")
        if maybe and not discarded:
            return (scripts + "Nothing was published by the rollback; the demo objects are still "
                    "in place. " + _not_discarded(self.client, maybe))
        if maybe:
            err.fix = _after_discard_fix(err.fix, Step(
                "run aiguard rollback %s again" % self.rid,
                web='press "Roll back %s" on Approve and install again' % self.rid))
        if err.code == "plan.publish_unknown":
            return scripts + "The rollback published nothing."
        if scripts:
            return scripts + "The demo objects are still in place."
        return "Nothing was changed by the rollback; the demo objects are still in place."

    # ------------------------------------------------------------------ install and the end

    def _install(self, step: PlanStep) -> Optional[AiguardError]:
        started = _now()
        plan = Plan(plan_id=self.result.plan_id, server=str(getattr(self.client, "server", "") or ""),
                    domain=self.point.get("domain"), gateway=self.gateway,
                    package=str(self.point.get("package")), threat_layer=None, steps=[], warnings=[],
                    created_at="", gateway_uid=self.point.get("gateway_uid"))
        err, task = _apply_install(self.client, plan, step, self.cb, self.log)
        for w in (task or {}).get("warnings") or []:
            self.result.warnings.append("Install warning: %s" % w)
        if err is not None:
            status, text = _install_outcome(
                self.client, self.gateway, step, err, self.log,
                access_carries_https=str(self.point.get("template") or "") == "https-inspection")
            self.result.install_status = status
            err.state = ("%s. %s Run aiguard rollback %s again (it skips what is gone), or install "
                         "the policy in SmartConsole." % (self._removed_text(), text, self.rid))
            err.details["action"] = rollback_action(self.rid)
            self._mark(install_error=_short(err.what, 200), install_status=status or None)
            return err
        self.result.installed = True
        self.result.install_status = {k: "installed" for k, on in (
            ("access", step.payload.get("access")),
            ("threat_prevention", step.payload.get("threat-prevention", True))) if on}
        _settle_installs(self.state, self.log, plan, step, started)
        return None

    def _finish(self) -> ApplyResult:
        result, point = self.result, self.point
        # Without an installation the gateway goes on enforcing the demo policy. Only a later
        # run of a point that was installed after its changes has nothing to install.
        pending = _install_step_of(point) is not None and not result.installed and (
            bool(self.changed) or point.get("install_pending") is not False)
        result.complete = not self.left and not pending
        if pending:
            result.warnings.append("The policy was not installed, so %s may still enforce the demo "
                                   "policy. Install the policy to finish the rollback." % self.gateway)
        self._mark(status="rolled-back" if result.complete else
                   "rollback-incomplete" if self.script_errors else PARTIAL_STATUS,
                   rolled_back_at=_now() if result.complete else None, install_pending=pending,
                   rollback_installed=bool(result.installed))
        if self.script_errors:
            return self._script_left(self.script_errors[0], pending)
        result.ok = True
        result.message = self._message()
        self.log.info("plan", result.message, steps=["%s:%s" % (s.id, s.status) for s in result.steps])
        return result

    def _script_left(self, err: PlanError, pending: bool) -> ApplyResult:
        state = self._removed_text()
        if self.result.installed:
            state += ". The policy was installed" if self._kept() else " and the policy installed"
        elif pending:
            state += ". The policy was not installed, so %s may still enforce the demo policy" % self.gateway
        state += (". A gateway setting is left, too; " if self._kept() or pending else
                  ". Only this gateway setting is left; ")
        err.state = state + ("run the commands under Fix, or run aiguard rollback %s again." % self.rid)
        self._mark(script_error=_short(err.what, 200))
        return self._fail(err)

    def _message(self) -> str:
        skipped = [s for s, _entry in self.undo if s.status == "skipped"]
        gone = [s for s in skipped if s.message == _GONE]
        kept = [s for s in skipped if s.message != _GONE]
        text = "Rolled back %s: removed %s%s%s." % (
            self.rid, _count(len(self.changed), "change"),
            ", ran %s" % _count(len(self.scripts_done), "gateway script") if self.scripts_done else "",
            ", installed the policy on %s" % self.gateway if self.result.installed else "")
        if gone:
            text += " Already gone: %s." % "; ".join(_object_of(s) for s in gone)
        if kept:
            text += " Kept: %s." % "; ".join(_object_of(s) for s in kept)
        if not self.result.complete:
            text += " Not finished yet. Run aiguard rollback %s again%s." % (
                self.rid, " when %s is no longer in use" % ", ".join(self._kept()) if self.left else "")
        return text


def _object_of(step: PlanStep) -> str:
    """The object an undo step is about: "Delete host X" -> "host X"."""
    return re.sub(r"^Delete ", "", step.describe)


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
            step.status, step.message = "skipped", _GONE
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
            step.status, step.message = "skipped", _GONE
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
