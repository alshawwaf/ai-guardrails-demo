"""Saved runs: what Logs and the Dashboard show."""

import json
import logging
import threading
import uuid
from datetime import datetime, timedelta

from sqlalchemy.exc import SQLAlchemyError

from guardrails.extensions import db, needs_app_context
from guardrails.models import Log
from guardrails.textsafe import clean_log_text
from guardrails.verdicts import VERDICTS, kind_of_saved, verdict_of_saved


def save_log_to_db(entry):
    """Write one run. Returns it as the pages see it.

    The verdict comes with the entry, or is worked out from the stored result.
    """
    result, request = entry.get("result"), entry.get("request")
    log = Log(
        kind=kind_of_saved(result),
        verdict=entry.get("verdict") if entry.get("verdict") in VERDICTS
        else verdict_of_saved(result, request, entry.get("error")),
        provider=entry.get("provider"),
        model=entry.get("model"),
        total_ms=entry.get("total_ms"),
        trace_json=entry.get("trace"),
        uuid=entry["id"],
        timestamp=datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S"),
        prompt=entry["prompt"],
        attack_vectors=entry.get("attack_vectors"),
        result_json=result,
        request_json=request,
        error=entry.get("error"),
    )
    row = log.to_dict()
    db.session.add(log)
    db.session.commit()
    return row


# Runs shown on the dashboard, newest first. Changed in place, under the lock.
analysis_logs = []
_ANALYSIS_LOGS_LOCK = threading.Lock()
GATEWAY_PROMPT_MAX = 20000


@needs_app_context
def store_run(entry):
    """Save one run so Logs and the Dashboard show it. Returns False when it was not saved."""
    try:
        row = save_log_to_db(entry)
    except Exception as exc:
        db.session.rollback()
        logging.error("Could not save a run: %s", clean_log_text(exc, 200))
        return False
    with _ANALYSIS_LOGS_LOCK:
        # Without the trace: nobody reads it from here, and it can be large.
        analysis_logs.insert(0, {**entry, "trace": None, **row})
        if len(analysis_logs) > 100:
            analysis_logs.pop()
    return True


def _normalize_log_timestamp(value):
    """'%Y-%m-%d %H:%M:%S' local time from a datetime, ISO string or None (now)."""
    fmt = "%Y-%m-%d %H:%M:%S"
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return datetime.strptime(text, fmt).strftime(fmt)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.now()
    else:
        dt = datetime.now()
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt.strftime(fmt)


def _gateway_flagged(entry, result):
    for part in (result, entry):
        if "flagged" in part:
            return bool(part["flagged"])
    return str(entry.get("verdict") or result.get("verdict") or "").upper() == "BLOCKED"


def _gateway_vectors(entry, result):
    """Attack vectors as short texts, once each. A lone "category" counts as one."""
    vectors = entry.get("attack_vectors")
    if vectors is None:
        vectors = result.get("attack_vectors")
    if vectors is None:
        vectors = [entry.get("category") or result.get("category") or ""]
    if isinstance(vectors, str):
        vectors = [vectors]
    names = [str(vector).strip()[:100] for vector in vectors or []]
    return list(dict.fromkeys(name for name in names if name))


def record_gateway_log(entry):
    """Record a Gateway Mode run so Logs and Dashboard show it next to playground runs.

    Accepts the same dict shape analyze() builds ({id?, timestamp?, prompt,
    result: {flagged, ...}, attack_vectors, request?, response?}). Tolerates a
    top-level "flagged" or "verdict" ("BLOCKED" means flagged) and a "category"
    when attack_vectors is missing. Adds source="gateway" (top level, and inside
    result/request because the Log table has no source column). Safe to call
    from background threads. Returns the normalized entry.
    """
    if not isinstance(entry, dict):
        raise TypeError("record_gateway_log() needs a dict")
    e = dict(entry)
    prompt = e.get("prompt")
    if prompt is None:
        prompt = e.get("text", "")
    prompt = str(prompt)[:GATEWAY_PROMPT_MAX]

    result = e.get("result")
    result = dict(result) if isinstance(result, dict) else {}
    # A "results" key would make the Logs page treat the row as a benchmark run.
    if "results" in result:
        result["probe_results"] = result.pop("results")

    result["flagged"] = _gateway_flagged(e, result)
    result["attack_vectors"] = clean_vectors = _gateway_vectors(e, result)
    result["source"] = "gateway"
    if e.get("verdict"):
        result.setdefault("verdict", e["verdict"])

    request_part = e.get("request")
    request_part = dict(request_part) if isinstance(request_part, dict) else {}
    request_part.setdefault("prompt", prompt)
    request_part["source"] = "gateway"

    normalized = dict(e)
    normalized.update(
        {
            "id": str(e.get("id") or uuid.uuid4()),
            "timestamp": _normalize_log_timestamp(e.get("timestamp")),
            "prompt": prompt,
            "result": result,
            "attack_vectors": clean_vectors,
            "request": request_part,
            "source": "gateway",
            "provider": request_part.get("provider"),
            "model": request_part.get("model"),
            "total_ms": result.get("ms") if isinstance(result.get("ms"), int) else None,
        }
    )
    error = normalized.get("error")
    normalized["error"] = clean_log_text(error, 1000) if error else None
    # JSON columns and /api/analytics need plain JSON (no datetimes/objects).
    normalized = json.loads(json.dumps(normalized, default=str))

    store_run(normalized)
    return normalized


def load_recent_logs_from_db():
    """Load all runs from the database into memory for the dashboard."""
    try:
        runs = [log.to_dict() for log in Log.query.order_by(Log.timestamp.desc()).all()]
    except SQLAlchemyError as e:
        logging.error("Could not load the runs from the database: %s", clean_log_text(e))
        return
    with _ANALYSIS_LOGS_LOCK:
        analysis_logs[:] = runs
    logging.info("Loaded %d runs from the database", len(runs))


def recent_runs():
    """A copy of the runs held in memory, newest first."""
    with _ANALYSIS_LOGS_LOCK:
        return list(analysis_logs)


def logs_between_dates(start, end):
    """Logs from the day start to the day end (both optional, both included), newest first."""
    query = Log.query
    if start:
        query = query.filter(Log.timestamp >= start)
    if end:
        query = query.filter(Log.timestamp < end + timedelta(days=1))
    return query.order_by(Log.timestamp.desc(), Log.id.desc())


def benchmark_runs():
    """Query for benchmark runs only: their result_json has a "results" list."""
    return Log.query.filter(Log.result_json["results"].as_string().isnot(None))


def find_run(run_id):
    return Log.query.filter_by(uuid=run_id).first()


def delete_run(log_id):
    """Returns False when there is no such run."""
    deleted = Log.query.filter_by(uuid=log_id).delete()
    db.session.commit()
    with _ANALYSIS_LOGS_LOCK:
        analysis_logs[:] = [log for log in analysis_logs if log["id"] != log_id]
    return deleted > 0


def delete_all_runs():
    db.session.query(Log).delete()
    db.session.commit()
    with _ANALYSIS_LOGS_LOCK:
        analysis_logs.clear()


def delete_benchmark_runs():
    """Delete the benchmark runs only. Returns how many."""
    deleted = benchmark_runs().delete(synchronize_session=False)
    db.session.commit()
    with _ANALYSIS_LOGS_LOCK:
        analysis_logs[:] = [log for log in analysis_logs if "results" not in (log["result"] or {})]
    return deleted
