"""Refused requests and the JSON responses of the console."""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence

from flask import jsonify

from aiguard import redact as _redact
from aiguard.errors import AiguardError, ConnectError, MgmtApiError, TlsTrustError

from . import webtext as _webtext


class BadInput(Exception):
    """A request the console refuses before anything is sent anywhere."""

    def __init__(self, what: str, *, why: Optional[str] = None,
                 fix: Optional[Sequence[str]] = None, field: Optional[str] = None,
                 status: int = 400, code: str = "web.invalid",
                 state: str = "Nothing was changed.", details: Optional[Dict[str, Any]] = None,
                 headers: Optional[Dict[str, str]] = None) -> None:
        super().__init__(what)
        self.what = what
        self.why = why
        self.fix = list(fix or [])
        self.field = field
        self.status = status
        self.code = code
        self.state = state
        self.details = dict(details or {})
        self.headers = dict(headers or {})

    def to_dict(self) -> Dict[str, Any]:
        return {"type": "BadInput", "code": self.code, "what": self.what, "server_said": None,
                "why": self.why, "fix": self.fix, "state": self.state,
                "details": dict(self.details), "field": self.field, "log_line": None}


def not_connected() -> BadInput:
    return BadInput("Not connected to a management server", code="web.not_connected",
                    status=409, why="This step needs a Management API session.",
                    fix=["Open Connect, sign in to the management server and pick a gateway"])


def no_gateway() -> BadInput:
    return BadInput("No gateway was chosen", code="web.no_gateway", status=409,
                    why="Preflight, the plan and the demo work on one gateway.",
                    fix=["Open Connect and pick the gateway your demo traffic goes through"])


def job_running(what: str = "Another operation is still running", *,
                fix: str = "Wait for it to finish, then try again",
                why: Optional[str] = None, job: Any = None) -> BadInput:
    """``job``: the running :class:`gateway_mode.jobs.Job`, when it is one. The page follows
    it instead of offering the action again."""
    state = "This request changed nothing."
    if job is not None and job.may_change:
        state += " The operation that is running can still change the policy."
    return BadInput(what, code="web.job_running", status=409, why=why, fix=[fix], state=state,
                    details={"job": {"id": job.id, "kind": job.kind, "label": job.label,
                                     "target": dict(job.target)}} if job is not None else None)


def session_closed() -> BadInput:
    return BadInput("The web session was closed while this request was running",
                    code="web.session_closed", status=409,
                    why="Disconnect was pressed (or the session expired) before the management "
                        "server answered.",
                    fix=["Connect again"],
                    state="Anything that logged in late was logged out again. Nothing was "
                          "changed.")


def too_many_sessions() -> BadInput:
    return BadInput("Too many browsers are connected with this login",
                    code="web.too_many_sessions", status=409,
                    why="Each browser has its own management session, and the limit for one "
                        "user is reached. Connected sessions are not closed for a new one.",
                    fix=["Press Disconnect in a browser that is no longer used, or wait until "
                         "it expires",
                         "Or raise AIGUARD_MAX_SESSIONS on the server"])


_STATUS_BY_CODE = {
    "engine.busy": 409, "web.job_running": 409, "engine.not_connected": 409,
    "engine.no_gateway": 409, "engine.no_plan": 409,
}


def http_status(exc: AiguardError) -> int:
    if exc.code in _STATUS_BY_CODE:
        return _STATUS_BY_CODE[exc.code]
    if isinstance(exc, (ConnectError, TlsTrustError, MgmtApiError)):
        return 502
    return 400


def safe_json(payload: Any, status: int = 200, *, raw: bool = False,
              headers: Optional[Dict[str, str]] = None):
    """JSON response: redacted, then (unless ``raw``) reworded for the web console."""
    data = _redact.redact_obj(payload)
    if not raw:
        data = _webtext.webify(data)
    resp = jsonify(data)
    resp.status_code = status
    resp.headers["Cache-Control"] = "no-store"
    for name, value in (headers or {}).items():
        resp.headers[name] = value
    return resp


def error_response(err: Dict[str, Any], status: int, headers: Optional[Dict[str, str]] = None):
    return safe_json({"ok": False, "error": err, "message": err.get("what")}, status,
                     headers=headers)


def ok_response(payload: Optional[Dict[str, Any]] = None, status: int = 200):
    body = {"ok": True}
    body.update(payload or {})
    return safe_json(body, status)
