"""Jobs, the run log and the report."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Sequence

from flask import request
from flask_login import login_required

from aiguard import report as _report

from .. import store as _store
from ..errors import BadInput, ok_response, safe_json
from ..guards import api, gateway_context, owner_key
from ..inputs import int_field
from ..jobs import file_name
from . import bp

_FILTER_RE = re.compile(r"^[A-Za-z_,\-]{0,100}$")
_JOB_ID_RE = re.compile(r"^[0-9a-f]{16}$")


@bp.route("/api/jobs/<job_id>", methods=["GET"])
@login_required
@api
def api_job(job_id: str):
    owner = owner_key()
    known = owner is not None and _JOB_ID_RE.match(job_id or "")
    job = gateway_context().jobs.get(job_id, owner) if known else None
    if job is None:
        raise BadInput("This job was not found", code="web.job_not_found", status=404,
                       why="Jobs belong to the browser that started them, and are forgotten when "
                           "the app restarts.",
                       fix=["Reload the page. If a change was running, check the rollback "
                            "points on Approve and install before you approve anything again"],
                       state="The console does not know how this operation ended.")
    return safe_json(job.to_dict())


def _log_totals(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """What ``RunLog.totals`` gives, for the file of a session that was closed."""
    levels: Dict[str, int] = {}
    for rec in records:
        level = str(rec.get("level") or "").upper()
        levels[level] = levels.get(level, 0) + 1
    return {"levels": levels,
            "components": sorted({str(r.get("component") or "") for r in records} - {""})}


@bp.route("/api/log", methods=["GET"])
@login_required
@api
def api_log():
    ctx = gateway_context()
    level = (request.args.get("level") or "").strip()
    component = (request.args.get("component") or "").strip()
    if not _FILTER_RE.match(level) or not _FILTER_RE.match(component):
        raise BadInput("Invalid log filter", fix=["Use level=ERROR,WARN and component=mgmt"])
    n = int_field(request.args.to_dict(), "n", label="n", default=200, lo=1, hi=2000)
    owner = owner_key()
    entry = ctx.store.get(owner, touch=False) if owner else None
    hist = ctx.store.history(owner)
    if entry is not None:
        log = entry.session.log
        records = log.tail(n, level=level or None, component=component or None)
        totals = log.totals()
        path = str(getattr(log, "path", "") or "") or None
    else:
        jsonl = hist.get("jsonl_path")
        records = _store.read_jsonl_tail(Path(jsonl), n, level or None,
                                         component or None) if jsonl else []
        totals = _log_totals(_store.read_jsonl_tail(Path(jsonl), 5000) if jsonl else [])
        path = hist.get("log_path")
    # Log lines are returned exactly as written (no web rewording).
    return safe_json({"ok": True, "records": records, "log_path": path, "log_file": file_name(path),
                      "components": totals["components"], "counts": totals["levels"],
                      "live": entry is not None},
                     raw=True)


@bp.route("/api/report", methods=["GET"])
@login_required
@api
def api_report():
    owner = owner_key()
    entry = gateway_context().store.get(owner, touch=False) if owner else None
    if entry is None:
        return ok_response({"report": None})
    return safe_json({"ok": True, "report": _report.build_report(entry.session)}, raw=True)
