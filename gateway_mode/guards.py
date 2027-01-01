"""Who is asking, which engine session is theirs, and the wrapper of every JSON route."""

from __future__ import annotations

import hashlib
import re
import secrets
import traceback
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, Tuple

from flask import current_app, g, request
from flask import session as flask_session
from flask_login import current_user

from aiguard.errors import AiguardError

from . import store as _store
from .context import EXT_KEY, GatewayContext
from .errors import (
    BadInput,
    error_response,
    http_status,
    job_running,
    no_gateway,
    not_connected,
    ok_response,
    session_closed,
    too_many_sessions,
)
from .inputs import text_field
from .jobs import error_dict

MAX_BODY_BYTES = 256 * 1024
_GW_SID_RE = re.compile(r"^[A-Za-z0-9_\-]{16,64}$")

Key = Tuple[str, str]


def gateway_context() -> GatewayContext:
    return current_app.extensions[EXT_KEY]


def user_id() -> str:
    try:
        return str(current_user.get_id())
    except Exception:  # noqa: BLE001
        return "unknown"


def owner_key(create: bool = False) -> Optional[Key]:
    """(user id, random browser id) for the signed-in user; None when there is none."""
    if not current_user.is_authenticated:
        return None
    sid = flask_session.get("gw_sid")
    if not isinstance(sid, str) or not _GW_SID_RE.match(sid):
        if not create:
            return None
        sid = secrets.token_urlsafe(24)
        flask_session["gw_sid"] = sid
    return (user_id(), sid)


def session_entry(*, create: bool = False) -> Tuple[Key, _store.Entry]:
    ctx = gateway_context()
    owner = owner_key(create=create)
    entry = ctx.store.get(owner) if owner else None
    if entry is None:
        if not create or owner is None:
            raise not_connected()
        entry = ctx.store.create(owner)
    return owner, entry  # type: ignore[return-value]


def is_connected(sess: Any) -> bool:
    """Logged in, or the server ended the session and the engine can log in again with the
    same credentials on the next operation."""
    client = getattr(sess, "client", None)
    if client is None:
        return False
    if getattr(client, "logged_in", False):
        return True
    relogin = getattr(client, "can_relogin", None)
    try:
        return bool(getattr(client, "session_expired", False) and callable(relogin)
                    and relogin())
    except Exception:  # noqa: BLE001 - informational
        return False


def match_logs(sess: Any) -> Optional[str]:
    """Match the results to the gateway logs; the reason it failed, or None."""
    try:
        failure = sess.correlate()
    except AiguardError as exc:
        return exc.what
    if isinstance(failure, dict) and failure.get("what"):
        return str(failure["what"])
    return None


def client_id(owner: Key) -> Dict[str, str]:
    """Who pressed the button, for the log. Many people can share one login, so the address
    and a short hash of the browser id tell them apart."""
    return {"client_address": request.remote_addr or "-",
            "browser": hashlib.sha256(owner[1].encode("utf-8")).hexdigest()[:8]}


def log_path_of(entry: Optional[_store.Entry]) -> Optional[str]:
    if entry is None:
        return None
    return entry.log_paths().get("log_path")


def need_idle(owner: Key, sess: Any, then: str) -> None:
    """Refuse while a job of this browser, or an engine operation, is running."""
    fix = "Wait for it to finish, then %s" % then
    job = gateway_context().jobs.running(owner)
    if job is not None:
        raise job_running(fix=fix, job=job)
    busy = _store.session_busy(sess)
    if busy:
        raise job_running("Another operation is still running (%s)" % busy, fix=fix)


def use_session(then: str, *, create: bool = False, connected: bool = False,
                gateway: bool = False) -> Tuple[Key, _store.Entry, Any]:
    """(owner, entry, engine session) for a request that changes something or talks to a
    server, when nothing else is running. ``create``: without a session, make one;
    ``connected`` and ``gateway``: what the request needs. ``then`` completes the advice
    "Wait for it to finish, then ..."."""
    owner, entry = session_entry(create=create)
    sess = entry.session
    if (connected or gateway) and not is_connected(sess):
        raise not_connected()
    if gateway and sess.gateway is None:
        raise no_gateway()
    need_idle(owner, sess, then)
    return owner, entry, sess


def refuse_if_closed(entry: _store.Entry) -> None:
    """The entry was closed (Disconnect, expiry) while this request was talking to the
    server: log out whatever the request logged in, then refuse."""
    if not entry.closed:
        return
    try:
        entry.session.close()
    except Exception:  # noqa: BLE001 - close never raises by contract
        pass
    raise session_closed()


def provider_field(data: Dict[str, Any]) -> str:
    name = text_field(data, "provider", label="The provider", max_len=40, default="openai")
    name = (name or "openai").lower()
    allowed = [p["name"] for p in gateway_context().providers()]
    if name not in allowed:
        raise BadInput("Unknown provider '%s'" % name[:40], field="provider",
                       fix=["Pick one of: %s" % ", ".join(allowed)])
    return name


def api(fn: Callable[..., Any]) -> Callable[..., Any]:
    """JSON API wrapper: JSON-object bodies for POST (415/413/400 otherwise), five-field
    errors for refused input and AiguardError. The last error stays for Diagnostics until
    the same operation works."""
    operation = fn.__name__.replace("api_", "", 1)

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any):
        if request.method == "POST":
            if not request.is_json:
                return error_response(BadInput(
                    "Send the request as JSON (Content-Type: application/json)",
                    code="web.unsupported_media_type", status=415).to_dict(), 415)
            length = request.content_length
            if length is not None and length > MAX_BODY_BYTES:
                return error_response(BadInput("The request is too large",
                                               code="web.too_large", status=413).to_dict(), 413)
            raw = request.get_data(cache=True)
            if len(raw) > MAX_BODY_BYTES:
                return error_response(BadInput("The request is too large",
                                               code="web.too_large", status=413).to_dict(), 413)
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return error_response(BadInput("The request body must be a JSON object",
                                               code="web.bad_json").to_dict(), 400)
            g.gw_body = data
        try:
            response = fn(*args, **kwargs)
            if request.method == "POST" and response.status_code == 200:    # 202: a job
                gateway_context().store.resolve_error(owner_key(), operation)
            return response
        except _store.SessionClosed:
            exc = session_closed()
            return error_response(exc.to_dict(), exc.status)
        except _store.TooManySessions:
            exc = too_many_sessions()
            return error_response(exc.to_dict(), exc.status)
        except BadInput as exc:
            return error_response(exc.to_dict(), exc.status, headers=exc.headers)
        except AiguardError as exc:
            owner = owner_key()
            entry = gateway_context().store.get(owner, touch=False) if owner else None
            err = error_dict(exc, log_path=log_path_of(entry))
            gateway_context().store.remember_error(owner, err, operation)
            return error_response(err, http_status(exc))
        except Exception as exc:  # noqa: BLE001 - JSON five-field error, details in the run log
            owner = owner_key()
            entry = gateway_context().store.get(owner, touch=False) if owner else None
            if entry is not None:
                try:
                    entry.session.log.error("web", "unexpected error in %s" % request.path,
                                            type=type(exc).__name__)
                    entry.session.log.debug("web", "traceback", traceback="".join(
                        traceback.format_exception(type(exc), exc, exc.__traceback__)).rstrip())
                except Exception:  # noqa: BLE001
                    pass
            err = error_dict(exc, log_path=log_path_of(entry))
            gateway_context().store.remember_error(owner, err, operation)
            return error_response(err, 500)

    return wrapper


def start_job(owner: Key, entry: _store.Entry, kind: str, fn: Callable[..., Any], *,
              steps: Optional[List[dict]] = None, label: str = "", operation: str = "",
              target: Optional[Dict[str, str]] = None, may_change: bool = False):
    """Run ``fn(job)`` in the background and answer 202 with the job. ``operation``: what
    its error is remembered under, when that is not ``kind``."""
    ctx = gateway_context()
    operation = operation or kind

    def settle(job: Any) -> None:
        if job.status == "done":
            ctx.store.resolve_error(owner, operation)

    job = ctx.jobs.start(kind, owner, fn, steps=steps, log_path=log_path_of(entry),
                         label=label or kind, target=target, may_change=may_change,
                         on_error=lambda err: ctx.store.remember_error(owner, err, operation),
                         on_done=settle)
    return ok_response({"job": job.to_dict()}, 202)
