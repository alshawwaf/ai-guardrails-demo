"""Saved runs: what Logs and the Dashboard show."""

import json
import logging
import re
import uuid
from datetime import datetime

from sqlalchemy import Text, cast

from guardrails.extensions import db, needs_app_context
from guardrails.models import Log
from guardrails.runs.timing import step_columns
from guardrails.textsafe import clean_log_text
from guardrails.verdicts import VERDICTS, kind_of_saved, verdict_of_saved


def save_log_to_db(entry):
    """Write one run.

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
        **step_columns(entry.get("trace")),
        uuid=entry["id"],
        timestamp=datetime.strptime(entry["timestamp"], "%Y-%m-%d %H:%M:%S"),
        prompt=entry["prompt"],
        attack_vectors=entry.get("attack_vectors"),
        result_json=result,
        request_json=request,
        error=entry.get("error"),
    )
    db.session.add(log)
    db.session.commit()


GATEWAY_PROMPT_MAX = 20000


@needs_app_context
def store_run(entry):
    """Save one run so Logs and the Dashboard show it. Returns False when it was not saved."""
    try:
        save_log_to_db(entry)
    except Exception as exc:
        db.session.rollback()
        logging.error("Could not save a run: %s", clean_log_text(exc, 200))
        return False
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
    # "results" is the key of the vendors in a benchmark run.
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
    # JSON columns need plain JSON (no datetimes/objects).
    normalized = json.loads(json.dumps(normalized, default=str))

    store_run(normalized)
    return normalized


def benchmark_runs():
    """Query for the benchmark runs."""
    return Log.query.filter(Log.kind == "benchmark")


def runs_of_job(kind, part, job_id):
    """The saved runs of a background job, in the order of its inputs.

    Each of them has {"id", "index", "inputs"} under the name ``part`` in its request.
    """
    if not re.fullmatch(r"[0-9a-f]{32}", job_id):
        return []
    found = Log.query.filter(Log.kind == kind, cast(Log.request_json, Text).contains(job_id))
    parts = [((run.request_json or {}).get(part) or {}, run) for run in found]
    return [run for job, run in sorted(
        ((job, run) for job, run in parts if job.get("id") == job_id),
        key=lambda pair: pair[0]["index"])]


def find_run(run_id):
    """The run with this id, or None."""
    return Log.query.filter_by(uuid=run_id).first()


def without_deleted_runs(job):
    """A job from memory, whose items do not name a run that was deleted meanwhile."""
    ids = [item["run_id"] for item in job["items"] if item["run_id"]]
    there = set(db.session.scalars(db.select(Log.uuid).where(Log.uuid.in_(ids))))
    return {**job, "items": [
        {**item, "run_id": item["run_id"] if item["run_id"] in there else None}
        for item in job["items"]]}


def delete_run(log_id):
    """Returns False when there is no such run."""
    deleted = Log.query.filter_by(uuid=log_id).delete()
    db.session.commit()
    return deleted > 0


def delete_runs(query, expected=None):
    """Delete the runs of a query. Returns how many it found.

    When that is not the ``expected`` number, nothing is deleted.
    """
    found = query.delete(synchronize_session=False)
    if expected is None or found == expected:
        db.session.commit()
    else:
        db.session.rollback()
    return found


def delete_benchmark_runs():
    """Delete the benchmark runs only. Returns how many."""
    return delete_runs(benchmark_runs())
