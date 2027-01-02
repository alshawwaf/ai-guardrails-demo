"""Small helpers that building, applying and rolling back share."""

from __future__ import annotations

import datetime as _dt
from typing import Any, Callable, Dict, List, Optional, Tuple

from .. import paths as _paths
from .. import redact as _redact
from ..errors import AiguardError, ConnectError, MgmtApiError
from ..runlog import NullLog
from ..state import State
from ..templates import MARKER
from .model import ProgressCb

_NOT_FOUND = "generic_err_object_not_found"
_COMMAND_NOT_FOUND = "generic_err_command_not_found"


def _log_of(client: Any, log: Any) -> Any:
    if log is not None:
        return log
    return getattr(client, "log", None) or NullLog()


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _log_err(log: Any, err: BaseException) -> None:
    """Log an error with all its fields (``RunLog.exception`` sets ``err.log_line``)."""
    try:
        log.exception(err, "plan")
    except Exception:  # noqa: BLE001 - logging must not hide the real error
        pass


def _emit(cb: Optional[ProgressCb], log: Any, step_id: str, status: str,
          pct: Optional[int], message: str) -> None:
    if cb is None:
        return
    try:
        cb(step_id, status, pct, _redact.redact(message or ""))
    except Exception as exc:  # noqa: BLE001 - a UI callback must not break the apply
        try:
            log.debug("plan", "progress callback failed", error=repr(exc))
        except Exception:  # noqa: BLE001
            pass


def _is_ours(obj: Any) -> bool:
    return isinstance(obj, dict) and MARKER in str(obj.get("comments") or "")


def _task_ids(resp: Any) -> List[str]:
    """``task-id`` (string or list) and ``tasks[]`` (strings or ``{"task-id": ...}``)."""
    out: List[str] = []
    if not isinstance(resp, dict):
        return out

    def add(value: Any) -> None:
        if isinstance(value, str) and value and value not in out:
            out.append(value)

    tid = resp.get("task-id")
    if isinstance(tid, list):
        for t in tid:
            add(t)
    else:
        add(tid)
    tasks = resp.get("tasks")
    if isinstance(tasks, list):
        for t in tasks:
            if isinstance(t, dict):
                add(t.get("task-id"))
            else:
                add(t)
    return out


def _short(text: str, limit: int = 80) -> str:
    # Redact first: a secret cut in half by the limit is no longer recognised.
    text = " ".join(_redact.redact(str(text or "")).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _probe(client: Any, probe: Dict[str, Any], warnings: Optional[List[str]] = None) -> Optional[dict]:
    """Read-only existence check: the object, or ``None`` when absent."""
    command = probe["command"]
    if not client.has(command):
        if warnings is not None:
            warnings.append("This management server has no %s command, so aiguard could not "
                            "check whether the object already exists." % command)
        return None
    try:
        reply = client.call(command, probe.get("payload") or {})
    except MgmtApiError as exc:
        if exc.api_code == _NOT_FOUND:
            return None
        if exc.api_code == _COMMAND_NOT_FOUND:
            if warnings is not None:
                warnings.append("%s is not available on this server; existence not checked."
                                % command)
            return None
        raise
    return reply if isinstance(reply, dict) else None


def _call_and_wait(client: Any, command: str, payload: dict, *, what: str,
                   on_progress: Optional[Callable[[int, str, str], None]] = None) -> Tuple[dict, Optional[dict]]:
    resp = client.call(command, payload)
    tids = _task_ids(resp)
    task = None
    if tids:
        try:
            task = client.wait_task(tids[0] if len(tids) == 1 else tids, what=what,
                                    progress_cb=on_progress, command=command)
        except AiguardError as exc:
            # The server accepted the command and runs it on its own: unless the task ended
            # as failed, its outcome is unknown to this client.
            exc.details.setdefault("task_id", tids[0])
            exc.details["task_submitted"] = True
            raise
    return (resp if isinstance(resp, dict) else {}), task


def _outcome_unknown(exc: BaseException) -> bool:
    """True when a command the server accepted may still have completed: a lost
    connection, a timeout or another error while waiting for its task. False when the
    task itself ended as failed, or the server refused the command."""
    if not isinstance(exc, AiguardError):
        return True
    if getattr(exc, "code", None) == "mgmt.task_failed":
        return False
    details = getattr(exc, "details", None) or {}
    submitted = bool(details.get("publish_submitted") or details.get("task_submitted")
                     or details.get("install_submitted"))
    if isinstance(exc, ConnectError):
        # No "request_sent" fact (not raised by MgmtClient): assume it may have arrived.
        return submitted or bool(details.get("request_sent", True))
    if getattr(exc, "code", None) == "mgmt.task_timeout":
        return True
    return submitted


def _may_have_changed(step: Any, exc: BaseException) -> bool:
    """True when the command of ``step`` may have been carried out although it did not succeed:
    no answer came, or its task ended half way."""
    return step is not None and (_outcome_unknown(exc)
                                 or getattr(exc, "code", None) == "mgmt.task_failed")


def _count(n: int, noun: str) -> str:
    return "%d %s%s" % (n, noun, "" if n == 1 else "s")


def _titles(steps: Any) -> str:
    """The steps in words, for a sentence."""
    return "; ".join(str(s.describe or s.id).split(". ")[0] for s in steps)


def _state_or_default(state: Any, home: Any = None) -> Any:
    return state if state is not None else State(_paths.state_path(home))
