"""Attempts per minute for the requests that reach another server.

Uses the app's Flask-Limiter storage when it is registered in
``current_app.extensions["limiter"]``, else a window in this process.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any, Dict, Tuple

from flask import current_app, request

from .errors import BadInput
from .guards import user_id

# Attempts per minute, per signed-in user and client address (each opens connections to
# a management server or the AI Guardrails cloud, or changes the policy).
RATE_LIMITS: Dict[str, int] = {"connect": 10, "domain": 10, "lakera": 10, "apply": 10,
                               "rollback": 10, "preflight": 20, "plan": 30, "gateway": 30,
                               "outbound-ca": 20, "prompt": 60, "scene": 20,
                               "correlate": 60, "tls-check": 30}


class LocalWindow(object):
    """Sliding one-minute window per key (used when the app has no Flask-Limiter)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: Dict[Tuple[str, str], "deque[float]"] = {}

    def hit(self, name: str, key: str, limit: int, window: float = 60.0) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 5000:
                self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > now - window}
            q = self._hits.setdefault((name, key), deque())
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False, max(1, int(q[0] + window - now) + 1)
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


LOCAL_WINDOW = LocalWindow()


def _app_limiter() -> Tuple[bool, Any]:
    """(enabled, Flask-Limiter instance or None) from ``current_app.extensions``."""
    exts = current_app.extensions.get("limiter")
    items = list(exts) if isinstance(exts, (set, frozenset, list, tuple)) else (
        [exts] if exts is not None else [])
    for lim in items:
        if getattr(lim, "enabled", True) is False:
            return False, None
        if getattr(lim, "limiter", None) is not None:
            return True, lim
    return True, None


def _hit(name: str, key: str, limit: int) -> Tuple[bool, int]:
    enabled, lim = _app_limiter()
    if not enabled:
        return True, 0
    if lim is not None:
        try:
            from limits import RateLimitItemPerMinute

            item = RateLimitItemPerMinute(limit)
            ids = ("aiguard-gateway", name, key)
            strategy = lim.limiter
            if strategy.hit(item, *ids):
                return True, 0
            try:
                reset = strategy.get_window_stats(item, *ids).reset_time
                retry = max(1, int(reset - time.time()) + 1)
            except Exception:  # noqa: BLE001 - the refusal stands without the exact time
                retry = 60
            return False, retry
        except Exception:  # noqa: BLE001 - storage problem: fall back to this process
            pass
    return LOCAL_WINDOW.hit(name, key, limit)


def rate_limit(name: str, what: str) -> None:
    """Refuse (429) the ``name`` request beyond :data:`RATE_LIMITS` per minute for this
    user and client address."""
    limit = RATE_LIMITS.get(name)
    if not limit:
        return
    key = "%s|%s" % (user_id(), request.remote_addr or "-")
    ok, retry = _hit(name, key, limit)
    if ok:
        return
    raise BadInput("Too many %s attempts: wait %d seconds and try again" % (what, retry),
                   code="web.rate_limited", status=429,
                   why="The console allows %d %s attempts per minute for each user and client."
                       % (limit, what),
                   fix=["Wait a minute, check the values, then try again"],
                   state="Nothing was sent.", details={"retry_after": retry},
                   headers={"Retry-After": str(retry)})
