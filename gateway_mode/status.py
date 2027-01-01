"""``GET status``: the engine's snapshot plus what only the console knows."""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import store as _store
from .guards import Key, gateway_context, user_id

IDLE_MINUTES = int(_store.IDLE_SECONDS // 60)
SYSTEM_DATA = "system data"


def web_connection(conn: Any) -> Any:
    """Connection dict for the pages: an MDS login without a domain works in "System Data",
    which is not a domain with gateways: ``domain`` None plus ``system_data`` True."""
    if not isinstance(conn, dict):
        return conn
    out = dict(conn)
    dom = out.get("domain")
    is_sd = bool(out.get("system_data")) or (
        isinstance(dom, str) and dom.strip().lower() == SYSTEM_DATA)
    if is_sd:
        out["domain"] = None
    out["system_data"] = is_sd
    return out


_EMPTY_STATUS: Dict[str, Any] = {
    "connected": False, "connection": None, "gateways": [], "gateway": None,
    "local_ip": None, "preflight": None, "plan": None, "https_plan": None, "demo_policy": None,
    "last_apply": None,
    "lakera": {"project_id": None, "validated": False, "validated_by": None, "message": "",
               "masked_key": "", "format_ok": False, "warnings": []},
    "direct_lakera": {"configured": False}, "provider_keys": {}, "moderation_enabled": None,
    "enforcement": None, "results": [], "summary": {"total": 0}, "rollbacks": [],
    "busy": None, "step": "connect", "log_path": None, "report_path": None,
    "warnings": [],
}


def status_payload(owner: Optional[Key], entry: Optional[_store.Entry]) -> Dict[str, Any]:
    ctx = gateway_context()
    if entry is not None:
        st = dict(entry.session.status())
    else:
        st = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
              for k, v in _EMPTY_STATUS.items()}
    job = ctx.jobs.latest(owner) if owner else None
    hist = ctx.store.history(owner)
    sess = entry.session if entry is not None else None
    st["connection"] = web_connection(st.get("connection"))
    st["job"] = job.to_dict() if job is not None else None
    st["web"] = {
        "session": entry is not None,
        "mgmt_ca": bool(entry is not None and entry.mgmt_ca),
        "outbound_ca": bool(entry is not None and entry.outbound_ca),
        "last_error": (entry.last_error if entry is not None else None) or hist.get("last_error"),
        "log_path": st.get("log_path") or hist.get("log_path"),
        "idle_minutes": IDLE_MINUTES,
        "user": user_id(),
        "plan_applied": bool((st.get("plan") or {}).get("published")),
        "moderation_on": bool(st.get("moderation_on")),
        "engine_busy": _store.session_busy(sess) if sess is not None else None,
    }
    st["defaults"] = ctx.defaults_view()
    return st
