"""The HTML pages, one per step."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

from flask import redirect, render_template, url_for
from flask_login import login_required

from aiguard.plan import THREAT_TRACKS

from ..guards import gateway_context, owner_key
from ..status import IDLE_MINUTES, status_payload
from . import bp

STEPS: List[Tuple[str, str]] = [
    ("connect", "Connect"),
    ("preflight", "Preflight"),
    ("configure", "Configure"),
    ("install", "Approve and install"),
    ("demo", "Run the demo"),
    ("diagnostics", "Logs and report"),
]
_STEP_IDS = [s for s, _ in STEPS]


def _page_context(step: str) -> Dict[str, Any]:
    ctx = gateway_context()
    owner = owner_key()
    entry = ctx.store.get(owner) if owner else None     # a page view restarts the idle timer
    saved = ctx.saved_key_view(entry.session if entry is not None else None)
    number = _STEP_IDS.index(step) + 1 if step in _STEP_IDS else 1
    return {
        "gw_steps": STEPS,
        "gw_step": step,
        "gw_step_no": number,
        "gw_step_total": len(STEPS),
        "gw_saved": {"project_id": ctx.saved_project_id(), "key_saved": saved["usable"],
                     "key_hint": saved["hint"], "key_exists": saved["exists"],
                     "key_reason": saved["reason"]},
        "gw_tracks": THREAT_TRACKS,
        "gw_idle_minutes": IDLE_MINUTES,
        "gw_defaults": ctx.defaults_view(),
    }


@bp.route("/")
@login_required
def index():
    owner = owner_key()
    entry = gateway_context().store.get(owner) if owner else None
    step = "connect"
    if entry is not None:
        step = str(status_payload(owner, entry).get("step") or "connect")
    if step not in _STEP_IDS:
        step = "connect"
    return redirect(url_for("gateway.%s" % step))


def _make_page(step: str) -> Callable[[], Any]:
    def view():
        return render_template("gateway/%s.html" % step, **_page_context(step))

    view.__name__ = "page_%s" % step
    return login_required(view)


for _step_id, _title in STEPS:
    bp.add_url_rule("/%s" % _step_id, endpoint=_step_id, view_func=_make_page(_step_id))
