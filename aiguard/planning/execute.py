"""Run single steps and record what happened. Used by apply and by rollback."""

from __future__ import annotations

import time
from typing import Any, Iterable, Optional, Tuple

from ..errors import AiguardError
from .common import _call_and_wait, _emit, _probe, _short
from .failures import _is_permission_error
from .model import Plan, PlanStep, ProgressCb


def _settle_installs(state: Any, log: Any, plan: Plan, step: PlanStep, started: str) -> None:
    """This installation also finishes earlier rollbacks that only waited for one, and brings
    earlier published changes to the gateway."""
    try:
        done = state.settle_installs(
            server=plan.server, domain=plan.domain, gateway=plan.gateway, package=plan.package,
            access=bool(step.payload.get("access")),
            threat_prevention=bool(step.payload.get("threat-prevention", True)),
            started=started, gateway_uid=plan.gateway_uid)
    except (ValueError, TypeError, OSError) as exc:
        log.warn("plan", "could not update earlier rollback points", error=str(exc))
        return
    if done:
        log.info("plan", "earlier rollback points were waiting for this installation", rollback_ids=done)


def _forget_moderation(state: Any, log: Any, point: dict) -> None:
    try:
        state.moderation_turned_off(server=str(point.get("server") or ""),
                                    domain=point.get("domain"),
                                    gateway=str(point.get("gateway") or ""),
                                    gateway_uid=point.get("gateway_uid"))
    except (ValueError, TypeError, OSError) as exc:
        log.warn("plan", "could not update other rollback points", error=str(exc))


def _skip_rest(steps: Iterable[PlanStep], cb: Optional[ProgressCb], log: Any, why: str) -> None:
    for s in steps:
        if s.status == "pending":
            s.status = "skipped"
            s.message = why
            _emit(cb, log, s.id, "skipped", None, why)


def _mark(state: Any, log: Any, rid: str, **kw: Any) -> None:
    try:
        state.mark_rollback(rid, **{k: v for k, v in kw.items() if v is not None})
    except (ValueError, TypeError, OSError) as exc:
        log.warn("plan", "could not update rollback point %s" % rid, error=str(exc))


def _apply_change(client: Any, step: PlanStep, cb: Optional[ProgressCb], log: Any) -> None:
    if step.action == "manual":
        step.status = "manual"
        step.message = "You do this (see the steps)"
        _emit(cb, log, step.id, "manual", None, step.message)
        return
    if step.action == "none":
        step.status = "skipped"
        step.message = step.message or "Already in place"
        _emit(cb, log, step.id, "skipped", None, step.message)
        return
    t0 = time.monotonic()
    step.status = "running"
    _emit(cb, log, step.id, "running", None, step.describe)
    name = step.payload.get("name") if isinstance(step.payload, dict) else None
    what = "%s %s" % (step.command, name) if name else str(step.command)
    resp, _task = _call_and_wait(client, str(step.command), step.payload, what=what,
                                 on_progress=lambda pct, st, msg: _emit(cb, log, step.id, "running",
                                                                        pct, msg or st))
    uid = resp.get("uid") if isinstance(resp.get("uid"), str) else None
    if not uid and step.action == "update":
        uid = step.existing_uid
    if not uid and step.exists:
        try:
            obj = _probe(client, step.exists)
            if obj and obj.get("uid"):
                uid = str(obj["uid"])
        except AiguardError as exc:
            log.warn("plan", "could not read the uid of %s" % step.id, error=exc.what)
    step.result_uid = uid
    step.ms = int((time.monotonic() - t0) * 1000)
    step.status = "done"
    step.message = "Created" if step.action == "add" else "Updated"
    log.info("plan", "step %s done" % step.id, command=step.command, uid=uid, ms=step.ms)
    _emit(cb, log, step.id, "done", 100, step.message)


def _apply_install(client: Any, plan: Plan, step: PlanStep, cb: Optional[ProgressCb],
                   log: Any) -> Tuple[Optional[AiguardError], Optional[dict]]:
    """Install; returns (error or None, the finished task dict or None)."""
    t0 = time.monotonic()
    step.status = "running"
    _emit(cb, log, step.id, "running", 0, step.describe)
    try:
        task = client.install_policy(plan.package, list(step.payload.get("targets") or [plan.gateway]),
                                     access=bool(step.payload.get("access")),
                                     threat_prevention=bool(step.payload.get("threat-prevention", True)),
                                     progress_cb=lambda pct, st, msg: _emit(cb, log, step.id, "running",
                                                                            pct, msg or st))
    except AiguardError as exc:
        step.status = "failed"
        step.message = exc.what
        step.ms = int((time.monotonic() - t0) * 1000)
        _emit(cb, log, step.id, "failed", None, exc.what)
        return exc, None
    step.ms = int((time.monotonic() - t0) * 1000)
    step.status = "done"
    step.message = "Installed on %s" % ", ".join(step.payload.get("targets") or [plan.gateway])
    warns = (task or {}).get("warnings") if isinstance(task, dict) else None
    if warns:
        step.message += " (with %d warning%s)" % (len(warns), "" if len(warns) == 1 else "s")
    _emit(cb, log, step.id, "done", 100, step.message)
    return None, (task if isinstance(task, dict) else None)


def _apply_script(client: Any, step: PlanStep, cb: Optional[ProgressCb], log: Any) -> Optional[AiguardError]:
    t0 = time.monotonic()
    step.status = "running"
    _emit(cb, log, step.id, "running", None, step.describe)
    targets = step.payload.get("targets")
    what = "%s on %s" % (step.payload.get("script-name") or "script",
                         ", ".join(targets) if isinstance(targets, list) else targets)
    try:
        _resp, task = _call_and_wait(client, str(step.command), step.payload, what=what,
                                     on_progress=lambda pct, st, msg: _emit(cb, log, step.id,
                                                                            "running", pct, msg or st))
    except AiguardError as exc:
        step.status = "failed"
        step.message = exc.what
        step.ms = int((time.monotonic() - t0) * 1000)
        _emit(cb, log, step.id, "failed", None, exc.what)
        return exc
    step.ms = int((time.monotonic() - t0) * 1000)
    step.status = "done"
    out = _short("; ".join((task or {}).get("messages") or []), 300)
    step.message = "Done" + (": " + out if out else "")
    log.info("plan", "script %s done" % step.id, targets=targets, output=out, ms=step.ms)
    _emit(cb, log, step.id, "done", 100, "Done")
    return None


def _manual_if_denied(step: PlanStep, exc: AiguardError, cb: Optional[ProgressCb], log: Any) -> None:
    """A script the administrator may not run is shown as "You do this", never as done."""
    if _is_permission_error(exc):
        step.status = "manual"
        step.message = ("You do this: this administrator may not run scripts on gateways "
                        "(Run One Time Script)")
        _emit(cb, log, step.id, "manual", None, step.message)
